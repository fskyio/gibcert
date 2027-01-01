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

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func acct(name string) *config.Account { return &config.Account{Name: name} }

func TestIssueWithFailoverPrimarySucceeds(t *testing.T) {
	issuers := []*config.Account{acct("primary"), acct("backup")}
	var tried []string
	var out bytes.Buffer
	err := issueWithFailover(&out, "foo", issuers, func(a *config.Account) error {
		tried = append(tried, a.Name)
		return nil
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(tried) != 1 || tried[0] != "primary" {
		t.Fatalf("tried %v, want only [primary]", tried)
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected output: %q", out.String())
	}
}

func TestIssueWithFailoverFallsBack(t *testing.T) {
	issuers := []*config.Account{acct("primary"), acct("backup")}
	var tried []string
	var out bytes.Buffer
	err := issueWithFailover(&out, "foo", issuers, func(a *config.Account) error {
		tried = append(tried, a.Name)
		if a.Name == "primary" {
			return errors.New("503 service unavailable")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(tried) != 2 || tried[1] != "backup" {
		t.Fatalf("tried %v, want [primary backup]", tried)
	}
	o := out.String()
	if !strings.Contains(o, "issuer primary failed") || !strings.Contains(o, "trying failover backup") {
		t.Errorf("transition message missing: %q", o)
	}
	if !strings.Contains(o, "issued via failover backup") {
		t.Errorf("success message missing: %q", o)
	}
}

func TestIssueWithFailoverAllFail(t *testing.T) {
	issuers := []*config.Account{acct("primary"), acct("backup")}
	err := issueWithFailover(new(bytes.Buffer), "foo", issuers, func(a *config.Account) error {
		return errors.New("boom-" + a.Name)
	})
	if err == nil {
		t.Fatal("want error, got nil")
	}
	for _, want := range []string{"primary: boom-primary", "backup: boom-backup"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("joined error %q missing %q", err, want)
		}
	}
}

// Configs that still name Buypass must keep loading: one dead CA may not stop
// the renewal of unrelated certificates.
func TestDiscontinuedCA(t *testing.T) {
	dir := t.TempDir()
	p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
	if err := os.WriteFile(p.Config, []byte(fmt.Sprintf(`
ca dev {
  type local
}
certificate dead.example {
  ca buypass
  names dead.example
  challenge http-01 {
    webroot %s
  }
}
certificate other.example {
  ca dev
  names other.example
}
`, dir)), 0o644); err != nil {
		t.Fatal(err)
	}
	const explanation = "stopped issuing certificates in October 2025"

	_, errOut, code := captureCommand(t, func() int { return cmdCheck(p, []string{"--no-preflight"}) })
	if code != 0 || strings.Count(errOut, explanation) != 1 || !strings.Contains(errOut, "dead.example") {
		t.Fatalf("check got code=%d stderr=%q, want one warning", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdRenew(p, []string{"--no-jitter"}) })
	if code != 1 || !strings.Contains(errOut, explanation) {
		t.Fatalf("renew got code=%d stderr=%q, want the reason", code, errOut)
	}
	store := storage.New(p.State)
	if _, err := store.LoadCertMeta("other.example"); err != nil {
		t.Fatalf("the unrelated certificate was not issued: %v", err)
	}
	if accountDirExists(store, "ca:buypass") {
		t.Fatal("created an account for a CA that does not issue")
	}
	applyPaths := &paths.Paths{Config: p.Config, State: filepath.Join(dir, "state-apply")}
	out, errOut, code := captureCommand(t, func() int { return cmdApply(applyPaths, []string{"--yes"}) })
	if code != 1 || !strings.Contains(errOut, explanation) || strings.Contains(out, "account buypass:") {
		t.Fatalf("apply got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	applyStore := storage.New(applyPaths.State)
	if _, err := applyStore.LoadCertMeta("other.example"); err != nil {
		t.Fatalf("apply did not issue the unrelated certificate: %v", err)
	}
	if accountDirExists(applyStore, "ca:buypass") {
		t.Fatal("apply created an implicit account for a discontinued CA")
	}
	out, _, code = captureCommand(t, func() int { return cmdCA(p, []string{"show", "buypass"}) })
	if code != 0 || !strings.Contains(out, "https://api.buypass.com/acme/directory") || !strings.Contains(out, "discontinued") {
		t.Fatalf("ca show got code=%d stdout=%q", code, out)
	}
	out, _, code = captureCommand(t, func() int { return cmdCA(p, []string{"list"}) })
	if code != 0 || strings.Count(out, "discontinued") != 1 {
		t.Fatalf("ca list got code=%d stdout=%q", code, out)
	}

	// A CA of the same name in the config is another CA.
	cfg := &config.Config{CAs: []*config.CA{{Name: "buypass", Type: "acme", Directory: "https://acme.example/directory"}}}
	if err := config.CheckIssuing(cfg, &config.Account{Name: "mine", CA: "buypass"}); err != nil {
		t.Fatalf("CheckIssuing with a configured CA: %v", err)
	}
}

func TestACMEIssuersForCertificate(t *testing.T) {
	cfg := &config.Config{
		Accounts: []*config.Account{{Name: "sectigo", CA: "buypass", Directory: "https://api.buypass.com/acme/directory"}},
		Certificates: []*config.Certificate{{
			Name:    "foo",
			Account: "sectigo",
			Failover: []config.Issuer{
				{CA: "letsencrypt"},
				{Account: "sectigo"},
			},
		}},
	}
	issuers, err := config.ACMEIssuersForCertificate(cfg, cfg.Certificates[0])
	if err != nil {
		t.Fatalf("ACMEIssuersForCertificate: %v", err)
	}
	got := []string{issuers[0].Name, issuers[1].Name, issuers[2].Name}
	want := []string{"sectigo", config.ImplicitACMEAccountName("letsencrypt"), "sectigo"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("issuer[%d]: got %q, want %q", i, got[i], want[i])
		}
	}
	// The implicit letsencrypt account should carry the builtin directory.
	if issuers[1].Directory == "" {
		t.Error("implicit letsencrypt issuer has empty directory")
	}
}

func TestApplySkipsDiscontinuedAccount(t *testing.T) {
	dir := t.TempDir()
	p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
	if err := os.WriteFile(p.Config, []byte(fmt.Sprintf(`
account retired {
    ca buypass
    proxy http://127.0.0.1:0
}
certificate dead.example {
    account retired
    names dead.example
    challenge http-01 {
        webroot %q
    }
}
`, dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := captureCommand(t, func() int { return cmdApply(p, []string{"--yes"}) })
	if code != 1 || !strings.Contains(errOut, "stopped issuing certificates") {
		t.Fatalf("expected a discontinued CA error, got %d: %s%s", code, out, errOut)
	}
	if accountDirExists(storage.New(p.State), "retired") || strings.Contains(out, "account retired: register") {
		t.Fatalf("apply should skip account registration for a discontinued CA: %s%s", out, errOut)
	}
}
