// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 FSKY <development@fsky.io>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package challenge

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/config"
)

func TestDNSNSUpdateProtocol(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nsupdate.log")
	script := filepath.Join(dir, "nsupdate-stub.sh")
	body := "#!/bin/sh\n" +
		"echo \"args=$*\" >> \"" + logPath + "\"\n" +
		"echo \"secret=$GIBCERT_TEST_SECRET_LEAK\" >> \"" + logPath + "\"\n" +
		"echo \"creds=$CREDENTIALS_DIRECTORY\" >> \"" + logPath + "\"\n" +
		"cat >> \"" + logPath + "\"\n" +
		"echo \"---\" >> \"" + logPath + "\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIBCERT_TEST_SECRET_LEAK", "must-not-leak")
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/gibcert.service")

	provider := &config.Provider{
		Name:   "rfc2136-test",
		Type:   "dns",
		Driver: "rfc2136",
		Fields: map[string][]string{
			"command": {script},
			"server":  {"192.0.2.53"},
			"zone":    {"example.com"},
		},
		Secrets: []*config.Secret{{Name: "tsig-key", File: "/tmp/Kexample.key"}},
	}

	d := &DNSNSUpdate{Provider: provider}
	cleanup, err := d.Present(context.Background(), Request{FQDN: "_acme-challenge.example.com", Value: "txt-value"})
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	cleanup()

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, want := range []string{
		"args=-k /tmp/Kexample.key",
		"secret=\n",
		"creds=\n",
		"server 192.0.2.53",
		"zone example.com.",
		"update add _acme-challenge.example.com. 60 TXT \"txt-value\"",
		"update delete _acme-challenge.example.com. TXT \"txt-value\"",
		"send",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("log missing %q:\n%s", want, got)
		}
	}
}

func TestDNSNSUpdateEditRecordDefaultsAndErrors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nsupdate.log")
	failFlag := filepath.Join(dir, "fail")
	script := filepath.Join(dir, "nsupdate-stub.sh")
	body := "#!/bin/sh\n" +
		"cat >> \"" + logPath + "\"\n" +
		"echo \"---\" >> \"" + logPath + "\"\n" +
		"if [ -f \"" + failFlag + "\" ]; then exit 12; fi\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	provider := &config.Provider{
		Name:   "rfc2136-test",
		Type:   "dns",
		Driver: "rfc2136",
		Fields: map[string][]string{
			"command": {script},
			"server":  {"192.0.2.53"},
		},
	}
	d := &DNSNSUpdate{Provider: provider}

	req := EditRequest{Owner: "_443._tcp.example.com", RecordType: "TLSA", RData: "3 1 1 abcdef"}
	if err := d.AddRecord(context.Background(), req); err != nil {
		t.Fatalf("AddRecord: %v", err)
	}
	if err := d.RemoveRecord(context.Background(), req); err != nil {
		t.Fatalf("RemoveRecord: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, want := range []string{
		"update add _443._tcp.example.com. 60 TLSA 3 1 1 abcdef",
		"update delete _443._tcp.example.com. TLSA 3 1 1 abcdef",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("log missing %q:\n%s", want, got)
		}
	}

	if err := os.WriteFile(failFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.AddRecord(context.Background(), req); err == nil || !strings.Contains(err.Error(), "nsupdate add") {
		t.Fatalf("AddRecord failure error = %v", err)
	}
}

func TestDNSNSUpdateCleanupWarning(t *testing.T) {
	dir := t.TempDir()
	failFlag := filepath.Join(dir, "fail-cleanup")
	script := filepath.Join(dir, "nsupdate-stub.sh")
	body := "#!/bin/sh\n" +
		"if [ -f \"" + failFlag + "\" ]; then\n" +
		"  if grep -q '^update delete ' >/dev/null; then\n" +
		"    exit 13\n" +
		"  fi\n" +
		"fi\n" +
		"cat >/dev/null\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	provider := &config.Provider{
		Name:   "rfc2136-test",
		Type:   "dns",
		Driver: "rfc2136",
		Fields: map[string][]string{"command": {script}},
	}
	var out bytes.Buffer
	d := &DNSNSUpdate{Provider: provider, Out: &out}
	cleanup, err := d.Present(context.Background(), Request{FQDN: "_acme-challenge.example.com", Value: "txt"})
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	if err := os.WriteFile(failFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanup()
	if got := out.String(); !strings.Contains(got, "warning: nsupdate cleanup failed") {
		t.Fatalf("cleanup warning missing:\n%s", got)
	}
}

func nsupdateBatchProvider(t *testing.T, withZone bool) (*config.Provider, string, string) {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nsupdate.log")
	failFlag := filepath.Join(dir, "fail")
	script := filepath.Join(dir, "nsupdate-stub.sh")
	body := "#!/bin/sh\n" +
		"cat >> \"" + logPath + "\"\n" +
		"echo \"---\" >> \"" + logPath + "\"\n" +
		"if [ -f \"" + failFlag + "\" ]; then exit 12; fi\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	fields := map[string][]string{"command": {script}, "server": {"192.0.2.53"}}
	if withZone {
		fields["zone"] = []string{"example.com"}
	}
	return &config.Provider{Name: "rfc2136-test", Type: "dns", Driver: "rfc2136", Fields: fields}, logPath, failFlag
}

func TestDNSNSUpdateApplyEditsSendsOneMessageWithZone(t *testing.T) {
	provider, logPath, failFlag := nsupdateBatchProvider(t, true)
	d := &DNSNSUpdate{Provider: provider}
	ops := []EditOp{
		{EditRequest: EditRequest{Owner: "_443._tcp.example.com", RecordType: "TLSA", RData: "3 1 1 aa", TTL: 300}},
		{EditRequest: EditRequest{Owner: "_443._tcp.example.com", RecordType: "TLSA", RData: "3 1 1 bb"}},
		{Remove: true, EditRequest: EditRequest{Owner: "_25._tcp.example.com", RecordType: "TLSA", RData: "3 1 1 cc", TTL: 300}},
	}
	if err := ApplyEdits(context.Background(), d, ops); err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "server 192.0.2.53\n" +
		"zone example.com.\n" +
		"update add _443._tcp.example.com. 300 TLSA 3 1 1 aa\n" +
		"update add _443._tcp.example.com. 60 TLSA 3 1 1 bb\n" +
		"update delete _25._tcp.example.com. TLSA 3 1 1 cc\n" +
		"send\n" +
		"---\n"
	if string(raw) != want {
		t.Fatalf("nsupdate input:\n%s\nwant:\n%s", raw, want)
	}

	if err := os.WriteFile(failFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyEdits(context.Background(), d, ops); err == nil || !strings.Contains(err.Error(), "nsupdate batch") {
		t.Fatalf("ApplyEdits failure error = %v", err)
	}
}

func TestDNSNSUpdateApplyEditsWithoutZoneSendsOneMessagePerOp(t *testing.T) {
	provider, logPath, _ := nsupdateBatchProvider(t, false)
	d := &DNSNSUpdate{Provider: provider}
	ops := []EditOp{
		{EditRequest: EditRequest{Owner: "_443._tcp.example.com", RecordType: "TLSA", RData: "3 1 1 aa"}},
		{EditRequest: EditRequest{Owner: "_443._tcp.example.net", RecordType: "TLSA", RData: "3 1 1 aa"}},
	}
	if err := ApplyEdits(context.Background(), d, ops); err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), "send\n---\n"); got != 2 {
		t.Fatalf("nsupdate ran %d times, want one message per op:\n%s", got, raw)
	}
}

func TestDNSNSUpdateReplaceRRSet(t *testing.T) {
	provider, logPath, _ := nsupdateBatchProvider(t, true)
	d := &DNSNSUpdate{Provider: provider}

	if _, err := d.ReplaceRRSet(context.Background(), RRSet{
		Owner: "ech.example.com", Type: "HTTPS", TTL: 300, RData: []string{`1 . ech=AQIDBA==`},
	}, ReplaceOptions{IfRevision: "rev"}); err == nil {
		t.Fatal("expected conditional replace to fail on nsupdate")
	}

	ttls, err := ReplaceRRSets(context.Background(), d, []RRSetReplaceOp{
		{RRSet: RRSet{Owner: "ech.example.com", Type: "HTTPS", TTL: 300, RData: []string{`1 . alpn="h2" ech=AQIDBA==`}}},
		{RRSet: RRSet{Owner: "old.example.com", Type: "HTTPS"}},
	})
	if err != nil {
		t.Fatalf("ReplaceRRSets: %v", err)
	}
	if !slices.Equal(ttls, []int{300, 0}) {
		t.Fatalf("ttls = %v, want [300 0]", ttls)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "server 192.0.2.53\n" +
		"zone example.com.\n" +
		"update delete ech.example.com. HTTPS\n" +
		"update add ech.example.com. 300 HTTPS 1 . alpn=\"h2\" ech=AQIDBA==\n" +
		"update delete old.example.com. HTTPS\n" +
		"send\n" +
		"---\n"
	if string(raw) != want {
		t.Fatalf("nsupdate script:\n%s\nwant:\n%s", raw, want)
	}
}

func TestDNSNSUpdateSystemdCredentialKeyFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nsupdate.log")
	script := filepath.Join(dir, "nsupdate-stub.sh")
	body := "#!/bin/sh\n" +
		"echo \"args=$*\" >> \"" + logPath + "\"\n" +
		"echo \"creds=$CREDENTIALS_DIRECTORY\" >> \"" + logPath + "\"\n" +
		"cat >/dev/null\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	provider := &config.Provider{
		Name:   "rfc2136-cred",
		Type:   "dns",
		Driver: "rfc2136",
		Fields: map[string][]string{
			"command": {script},
			"server":  {"192.0.2.53"},
			"zone":    {"example.com"},
		},
		Secrets: []*config.Secret{{Name: "tsig-key", SystemdCredential: "tsig.key"}},
	}

	d := &DNSNSUpdate{Provider: provider}

	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := d.Present(context.Background(), Request{FQDN: "_acme-challenge.example.com", Value: "txt"}); err == nil || !strings.Contains(err.Error(), "CREDENTIALS_DIRECTORY") {
		t.Fatalf("Present without CREDENTIALS_DIRECTORY got %v, want CREDENTIALS_DIRECTORY error", err)
	}

	credDir := filepath.Join(dir, "creds")
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	cleanup, err := d.Present(context.Background(), Request{FQDN: "_acme-challenge.example.com", Value: "txt"})
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	cleanup()

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	wantArg := "args=-k " + filepath.Join(credDir, "tsig.key")
	if !strings.Contains(string(raw), wantArg) || !strings.Contains(string(raw), "creds=\n") {
		t.Fatalf("log missing expected -k or scrubbed creds:\n%s", raw)
	}
}
