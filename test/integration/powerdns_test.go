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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPowerDNSDNS01TLSAAndECHPatch(t *testing.T) {
	pdns := startPowerDNS(t, pdnsZoneSpec{
		Name: "example.test",
		Records: []pdnsRecordSeed{
			{
				Name:    "example.test",
				Type:    "HTTPS",
				Content: `1 . alpn="h2,h3" ipv4hint=192.0.2.10`,
				TTL:     60,
			},
		},
	})
	pebble := startPebble(t, pebbleOptions{
		DNSServer: pdns.DNSAddr,
	})

	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	deployDir := filepath.Join(work, "deploy")
	if err := os.MkdirAll(deployDir, 0o755); err != nil {
		t.Fatal(err)
	}

	apiKeyFile := filepath.Join(work, "pdns-api-key")
	if err := os.WriteFile(apiKeyFile, []byte(pdns.APIKey+"\n"), 0o600); err != nil {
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

provider pdns {
	type dns
	driver powerdns
	api-url %q
	server-id localhost
	ttl 60

	secret api-key {
		file %q
	}
}

certificate wildcard {
	account pebble
	names example.test *.example.test

	challenge dns-01 {
		provider pdns
		propagation-timeout 0s
	}

	tlsa {
		provider pdns
		port 443
		ttl 60
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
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

	dns existing-https {
		provider pdns
		mode patch
		names example.test
		ttl 60
	}
}
`,
		pebble.DirectoryURL,
		pdns.APIURL,
		apiKeyFile,
		filepath.Join(deployDir, "fullchain.pem"),
		filepath.Join(deployDir, "privkey.pem"),
		filepath.Join(deployDir, "current.ech"),
		filepath.Join(deployDir, "previous.ech"),
		filepath.Join(deployDir, "ech.b64"),
	)

	cfgPath := filepath.Join(work, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")

	// Verify real Pebble cert was issued via PowerDNS DNS-01.
	roots := pebble.RootCertPool(t)
	verifyFullchainPEM(t, filepath.Join(deployDir, "fullchain.pem"), []string{"example.test", "*.example.test"}, roots)

	// Verify challenge TXT record was cleaned up in PowerDNS.
	txts, err := digShort(t, pdns.Host, pdns.DNSPort, "_acme-challenge.example.test", "TXT")
	if err != nil {
		t.Fatalf("dig TXT: %v", err)
	}
	if len(txts) != 0 {
		t.Fatalf("_acme-challenge.example.test TXT not cleaned up in PowerDNS: %v", txts)
	}

	// Verify TLSA records (current + staged next) exist in PowerDNS.
	tlsaRecs, err := digShort(t, pdns.Host, pdns.DNSPort, "_443._tcp.example.test", "TLSA")
	if err != nil {
		t.Fatalf("dig TLSA: %v", err)
	}
	if len(tlsaRecs) != 2 {
		t.Fatalf("PowerDNS TLSA count = %d (%v), want 2", len(tlsaRecs), tlsaRecs)
	}

	// Verify ECH mode patch preserved existing alpn and ipv4hint while adding ech=.
	b64First, err := os.ReadFile(filepath.Join(deployDir, "ech.b64"))
	if err != nil {
		t.Fatal(err)
	}
	echFirst := strings.TrimSpace(string(b64First))
	httpsRecs, err := digShort(t, pdns.Host, pdns.DNSPort, "example.test", "HTTPS")
	if err != nil {
		t.Fatalf("dig HTTPS: %v", err)
	}
	if len(httpsRecs) != 1 {
		t.Fatalf("PowerDNS HTTPS records = %v, want 1", httpsRecs)
	}
	for _, want := range []string{"h2,h3", "192.0.2.10", echFirst} {
		if !strings.Contains(httpsRecs[0], want) {
			t.Fatalf("PowerDNS patched HTTPS %q missing %q", httpsRecs[0], want)
		}
	}

	// Rotate ECH and verify PowerDNS conditional patch (GetRRSet + IfRevision + ReplaceRRSet) succeeds.
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "ech", "rotate", "--force", "edge")

	b64Second, err := os.ReadFile(filepath.Join(deployDir, "ech.b64"))
	if err != nil {
		t.Fatal(err)
	}
	echSecond := strings.TrimSpace(string(b64Second))
	if echSecond == "" || echSecond == echFirst {
		t.Fatalf("ECH did not rotate: before=%q after=%q", echFirst, echSecond)
	}
	httpsAfter, err := digShort(t, pdns.Host, pdns.DNSPort, "example.test", "HTTPS")
	if err != nil {
		t.Fatalf("dig HTTPS after rotate: %v", err)
	}
	if len(httpsAfter) != 1 || !strings.Contains(httpsAfter[0], echSecond) || !strings.Contains(httpsAfter[0], "192.0.2.10") {
		t.Fatalf("PowerDNS HTTPS after rotate = %v, want ech=%q and preserved ipv4hint", httpsAfter, echSecond)
	}
}
