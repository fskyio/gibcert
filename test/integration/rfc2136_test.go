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

//go:build integration

package integration

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// rfc2136Servers are the authoritative servers every RFC 2136 test runs
// against.
var rfc2136Servers = []struct {
	name  string
	start func(*testing.T, ...zoneSpec) *rfc2136Instance
}{
	{"knot", startKnot},
	{"bind", startNamed},
}

type rfc2136ClientVariant struct {
	name    string
	command string
	keyFile func(*rfc2136Instance) string
}

func rfc2136Variants(t *testing.T) []rfc2136ClientVariant {
	t.Helper()
	return []rfc2136ClientVariant{
		{
			name:    "nsupdate",
			command: requireBin(t, "nsupdate"),
			keyFile: func(k *rfc2136Instance) string { return k.BINDKeyFile },
		},
		{
			name:    "knsupdate",
			command: requireBin(t, "knsupdate"),
			keyFile: func(k *rfc2136Instance) string { return k.KnotKeyFile },
		},
	}
}

func TestRFC2136DNS01WithNSUpdateAndKNSUpdate(t *testing.T) {
	for _, server := range rfc2136Servers {
		for _, variant := range rfc2136Variants(t) {
			t.Run(server.name+"/"+variant.name, func(t *testing.T) {
				testRFC2136DNS01(t, server.start, variant)
			})
		}
	}
}

func testRFC2136DNS01(t *testing.T, start func(*testing.T, ...zoneSpec) *rfc2136Instance, variant rfc2136ClientVariant) {
	dns := start(t,
		zoneSpec{
			Name: "example.test.",
			Records: []string{
				// Keep alias targets inside example.test. so the server's authoritative
				// answers include both CNAME and target TXT for Pebble's stub resolver.
				"_acme-challenge.alias IN CNAME _acme-challenge.alias.example.test.acme-alias.example.test.",
				"_acme-challenge.shared IN CNAME shared-record.acme-alias.example.test.",
			},
		},
	)
	pebble := startPebble(t, pebbleOptions{
		DNSServer: dns.Addr,
	})

	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	deployDir := filepath.Join(work, "deploy")
	if err := os.MkdirAll(deployDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cfgText := fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}

provider dns-main {
	type dns
	driver rfc2136
	command %q
	server %s
	zone example.test

	secret tsig-key {
		file %q
	}
}

certificate wildcard {
	account pebble
	names example.test *.example.test

	challenge dns-01 {
		provider dns-main
		propagation-timeout 0s
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}

certificate aliased {
	account pebble
	names alias.example.test

	challenge dns-01 {
		provider dns-main
		alias-domain acme-alias.example.test
		propagation-timeout 0s
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}

certificate shared-alias {
	account pebble
	names shared.example.test

	challenge dns-01 {
		provider dns-main
		alias-fqdn shared-record.acme-alias.example.test
		propagation-timeout 0s
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`,
		pebble.DirectoryURL,
		variant.command, dns.ServerField, variant.keyFile(dns),
		filepath.Join(deployDir, "wildcard-fullchain.pem"),
		filepath.Join(deployDir, "wildcard-key.pem"),
		filepath.Join(deployDir, "aliased-fullchain.pem"),
		filepath.Join(deployDir, "aliased-key.pem"),
		filepath.Join(deployDir, "shared-fullchain.pem"),
		filepath.Join(deployDir, "shared-key.pem"),
	)

	cfgPath := filepath.Join(work, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "check")
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "plan")
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")

	roots := pebble.RootCertPool(t)
	verifyFullchainPEM(t, filepath.Join(deployDir, "wildcard-fullchain.pem"), []string{"example.test", "*.example.test"}, roots)
	verifyFullchainPEM(t, filepath.Join(deployDir, "aliased-fullchain.pem"), []string{"alias.example.test"}, roots)
	verifyFullchainPEM(t, filepath.Join(deployDir, "shared-fullchain.pem"), []string{"shared.example.test"}, roots)

	// Verify challenge TXT records were cleaned up on the server after issuance.
	for _, owner := range []string{
		"_acme-challenge.example.test",
		"_acme-challenge.alias.example.test.acme-alias.example.test",
		"shared-record.acme-alias.example.test",
	} {
		txts, err := digShort(t, dns.Host, dns.Port, owner, "TXT")
		if err != nil {
			t.Fatalf("dig %s TXT: %v", owner, err)
		}
		if len(txts) != 0 {
			t.Fatalf("%s TXT was not cleaned up on the server: %v", owner, txts)
		}
	}
}

func TestRFC2136TLSAReconcileAndRollover(t *testing.T) {
	for _, server := range rfc2136Servers {
		for _, variant := range rfc2136Variants(t) {
			zoneModes := []bool{true, false}
			if variant.name == "knsupdate" {
				// Unlike BIND nsupdate, Knot's knsupdate does not auto-discover
				// zones via SOA queries and requires an explicit zone directive.
				zoneModes = []bool{true}
			}
			for _, withZone := range zoneModes {
				name := fmt.Sprintf("%s/%s/zone=%t", server.name, variant.name, withZone)
				t.Run(name, func(t *testing.T) {
					dns := server.start(t, zoneSpec{Name: "example.test."})
					pebble := startPebble(t, pebbleOptions{
						DNSServer: dns.Addr,
					})

					work := t.TempDir()
					stateDir := filepath.Join(work, "state")
					zoneLine := ""
					if withZone {
						zoneLine = "zone example.test"
					}

					cfgText := fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}

provider dns-server {
	type dns
	driver rfc2136
	command %q
	server %s
	%s

	secret tsig-key {
		file %q
	}
}

certificate mail {
	account pebble
	names example.test

	challenge dns-01 {
		provider dns-server
		propagation-timeout 0s
	}

	tlsa {
		provider dns-server
		port 443
		port 25
		ttl 1
	}
}
`,
						pebble.DirectoryURL,
						variant.command, dns.ServerField, zoneLine, variant.keyFile(dns),
					)

					cfgPath := filepath.Join(work, "gibcert.scfg")
					if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
						t.Fatal(err)
					}

					mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")

					// Both current and pre-staged next-key TLSA records should be published on both ports.
					for _, owner := range []string{"_443._tcp.example.test", "_25._tcp.example.test"} {
						recs, err := digShort(t, dns.Host, dns.Port, owner, "TLSA")
						if err != nil {
							t.Fatalf("dig %s TLSA: %v", owner, err)
						}
						if len(recs) != 2 {
							t.Fatalf("%s TLSA count = %d (%v), want 2 (current + staged next key)", owner, len(recs), recs)
						}
					}

					store := storage.New(stateDir)
					metaBefore, err := store.LoadCertMeta("mail")
					if err != nil || metaBefore.TLSA == nil {
						t.Fatalf("LoadCertMeta before renew: %+v, err=%v", metaBefore, err)
					}
					oldCurrent := metaBefore.TLSA.CurrentValue
					oldNext := metaBefore.TLSA.NextValue
					if oldCurrent == "" || oldNext == "" || oldCurrent == oldNext {
						t.Fatalf("unexpected TLSA values before renew: current=%q next=%q", oldCurrent, oldNext)
					}
					oldCurrentParts := strings.Fields(oldCurrent)
					oldNextParts := strings.Fields(oldNext)
					oldCurrentHex := oldCurrentParts[len(oldCurrentParts)-1]
					oldNextHex := oldNextParts[len(oldNextParts)-1]

					// Wait past the 1s TLSA TTL so gibcert promotes the staged next key,
					// then re-issue and verify the old TLSA record is removed from Knot.
					time.Sleep(1200 * time.Millisecond)
					mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "issue", "mail")

					metaAfter, err := store.LoadCertMeta("mail")
					if err != nil || metaAfter.TLSA == nil {
						t.Fatalf("LoadCertMeta after renew: %+v, err=%v", metaAfter, err)
					}
					if metaAfter.TLSA.CurrentValue != oldNext {
						t.Fatalf("after renew current value = %q, want promoted next %q", metaAfter.TLSA.CurrentValue, oldNext)
					}

					recs, err := digShort(t, dns.Host, dns.Port, "_443._tcp.example.test", "TLSA")
					if err != nil {
						t.Fatalf("dig TLSA after renew: %v", err)
					}
					if len(recs) != 2 {
						t.Fatalf("after renew _443 TLSA count = %d (%v), want 2", len(recs), recs)
					}
					joined := strings.ToLower(strings.ReplaceAll(strings.Join(recs, "\n"), " ", ""))
					if strings.Contains(joined, strings.ToLower(oldCurrentHex)) {
						t.Fatalf("stale old TLSA digest %s still present on the server: %v", oldCurrentHex, recs)
					}
					if !strings.Contains(joined, strings.ToLower(oldNextHex)) {
						t.Fatalf("promoted TLSA digest %s missing on the server: %v", oldNextHex, recs)
					}
				})
			}
		}
	}
}

func TestRFC2136ECHReplaceAndRotate(t *testing.T) {
	for _, server := range rfc2136Servers {
		for _, variant := range rfc2136Variants(t) {
			t.Run(server.name+"/"+variant.name, func(t *testing.T) {
				dns := server.start(t, zoneSpec{Name: "example.test."})

				work := t.TempDir()
				stateDir := filepath.Join(work, "state")
				deployDir := filepath.Join(work, "deploy")
				if err := os.MkdirAll(deployDir, 0o755); err != nil {
					t.Fatal(err)
				}

				cfgText := fmt.Sprintf(`
provider dns-server {
	type dns
	driver rfc2136
	command %q
	server %s
	zone example.test

	secret tsig-key {
		file %q
	}
}

ech edge {
	public-name example.test

	rotate {
		every 30d
		grace-period 5m
	}

	deploy nginx {
		current %q
		previous %q
		config-b64 %q
		mode 0600
	}

	dns public {
		provider dns-server
		mode replace
		names example.test
		ttl 60
		alpn h2 h3
		ipv4hint 192.0.2.1
	}
}
`,
					variant.command, dns.ServerField, variant.keyFile(dns),
					filepath.Join(deployDir, "current.ech"),
					filepath.Join(deployDir, "previous.ech"),
					filepath.Join(deployDir, "ech.b64"),
				)

				cfgPath := filepath.Join(work, "gibcert.scfg")
				if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
					t.Fatal(err)
				}

				mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")

				b64First, err := os.ReadFile(filepath.Join(deployDir, "ech.b64"))
				if err != nil {
					t.Fatalf("read ech.b64: %v", err)
				}
				echFirst := strings.TrimSpace(string(b64First))
				if echFirst == "" {
					t.Fatal("ech.b64 is empty")
				}

				recs, err := digShort(t, dns.Host, dns.Port, "example.test", "HTTPS")
				if err != nil {
					t.Fatalf("dig HTTPS: %v", err)
				}
				if len(recs) != 1 {
					t.Fatalf("HTTPS records = %v, want 1", recs)
				}
				if !strings.Contains(recs[0], echFirst) || !strings.Contains(recs[0], "192.0.2.1") {
					t.Fatalf("HTTPS record %q missing expected ECH config %q or ipv4hint", recs[0], echFirst)
				}

				// Rotate ECH and verify the HTTPS record reflects the new ECHConfigList.
				mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "ech", "rotate", "--force", "edge")

				b64Second, err := os.ReadFile(filepath.Join(deployDir, "ech.b64"))
				if err != nil {
					t.Fatalf("read ech.b64 after rotate: %v", err)
				}
				echSecond := strings.TrimSpace(string(b64Second))
				if echSecond == "" || echSecond == echFirst {
					t.Fatalf("ech.b64 did not rotate: before=%q after=%q", echFirst, echSecond)
				}

				recsAfter, err := digShort(t, dns.Host, dns.Port, "example.test", "HTTPS")
				if err != nil {
					t.Fatalf("dig HTTPS after rotate: %v", err)
				}
				if len(recsAfter) != 1 || !strings.Contains(recsAfter[0], echSecond) {
					t.Fatalf("HTTPS after rotate = %v, want new ECH %q", recsAfter, echSecond)
				}
			})
		}
	}
}

func TestDNSCheckerAgainstRealKnotAuthoritativeServer(t *testing.T) {
	knot := startKnot(t, zoneSpec{
		Name: "example.test.",
		Records: []string{
			"_acme-challenge.cname IN CNAME _acme-challenge.target.example.test.",
		},
	})

	nsupdateBin := requireBin(t, "nsupdate")
	provider := &config.Provider{
		Name:   "knot",
		Type:   "dns",
		Driver: "rfc2136",
		Fields: map[string][]string{
			"command": {nsupdateBin},
			"server":  {knot.ServerField},
			"zone":    {"example.test"},
		},
		Secrets: []*config.Secret{{Name: "tsig-key", File: knot.BINDKeyFile}},
	}

	updater := &challenge.DNSNSUpdate{Provider: provider}
	cleanup, err := updater.Present(context.Background(), challenge.Request{
		FQDN:  "_acme-challenge.target.example.test",
		Value: "knot-live-token-12345",
	})
	if err != nil {
		t.Fatalf("Present via real nsupdate to Knot: %v", err)
	}
	defer cleanup()

	// Exercise real Go DNS client queries against Knot over UDP/TCP (not mocked).
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, knot.Addr)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cname, err := resolver.LookupCNAME(ctx, "_acme-challenge.cname.example.test.")
	if err != nil {
		t.Fatalf("LookupCNAME against Knot: %v", err)
	}
	if strings.TrimSuffix(strings.ToLower(cname), ".") != "_acme-challenge.target.example.test" {
		t.Fatalf("LookupCNAME = %q, want _acme-challenge.target.example.test.", cname)
	}

	txts, err := resolver.LookupTXT(ctx, "_acme-challenge.target.example.test.")
	if err != nil {
		t.Fatalf("LookupTXT against Knot: %v", err)
	}
	if len(txts) != 1 || txts[0] != "knot-live-token-12345" {
		t.Fatalf("LookupTXT = %v, want [knot-live-token-12345]", txts)
	}
}
