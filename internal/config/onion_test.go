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

package config

import (
	"strings"
	"testing"
)

const testOnionV3 = "5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion"

func TestOnionConfigParseValidateAndGroups(t *testing.T) {
	input := `
ca onion-ca {
	type acme
	directory http://acme.api.35ukth27shac6ef2n3brtcjoft3yg64qxjkadvkx7ueytjolzvbyvnqd.onion/directory
	proxy socks5h://127.0.0.1:9050
}

account onion-acct {
	ca onion-ca
}

account onion-override {
	ca onion-ca
	proxy socks5h://127.0.0.1:9150
}

group onion-group {
	account onion-acct
	challenge onion-csr-01
	onion {
		hs-dir /var/lib/tor/{cert}
		secret-key {
			file /etc/gibcert/keys/{name}.key
		}
		caa 128 issue "ca.example;validationmethods=onion-csr-01"
		caa 0 iodef "mailto:ops@example.com"
	}
}

certificate my-site {
	groups onion-group
	names ` + testOnionV3 + ` *.` + testOnionV3 + `
}

certificate my-http-onion {
	account onion-override
	names www.` + testOnionV3 + `
	challenge http-01 {
		listen "127.0.0.1:8080"
	}
}
`
	cfg, err := Read(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	if cfg.Accounts[0].Proxy != "socks5h://127.0.0.1:9050" {
		t.Fatalf("inherited account proxy = %q, want socks5h://127.0.0.1:9050", cfg.Accounts[0].Proxy)
	}
	if cfg.Accounts[1].Proxy != "socks5h://127.0.0.1:9150" {
		t.Fatalf("overridden account proxy = %q, want socks5h://127.0.0.1:9150", cfg.Accounts[1].Proxy)
	}

	c := cfg.Certificates[0]
	if c.Challenge.Type != "onion-csr-01" {
		t.Fatalf("challenge = %q, want onion-csr-01", c.Challenge.Type)
	}
	if c.Onion == nil {
		t.Fatal("expected inherited onion block")
	}
	if len(c.Onion.HSDirs) != 1 || c.Onion.HSDirs[0] != "/var/lib/tor/my-site" {
		t.Fatalf("hs-dirs = %v, want [/var/lib/tor/my-site]", c.Onion.HSDirs)
	}
	if len(c.Onion.SecretKeys) != 1 || c.Onion.SecretKeys[0].File != "/etc/gibcert/keys/"+testOnionV3+".key" {
		t.Fatalf("secret-keys = %+v", c.Onion.SecretKeys)
	}
	if len(c.Onion.CAA) != 2 || c.Onion.CAA[0].Flags != 128 || c.Onion.CAA[0].Tag != "issue" {
		t.Fatalf("caa = %+v", c.Onion.CAA)
	}
}

func TestOnionImplicitAccountInheritsCAProxy(t *testing.T) {
	input := `
ca onion-ca {
	type acme
	directory http://acme.api.35ukth27shac6ef2n3brtcjoft3yg64qxjkadvkx7ueytjolzvbyvnqd.onion/directory
	proxy socks5h://127.0.0.1:9050
}

certificate my-site {
	ca onion-ca
	names ` + testOnionV3 + `
	challenge onion-csr-01
	onion {
		hs-dir /var/lib/tor/my-site
	}
}
`
	cfg, err := Read(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	acct, err := ACMEAccountForCertificate(cfg, cfg.Certificates[0])
	if err != nil {
		t.Fatalf("ACMEAccountForCertificate: %v", err)
	}
	if acct.Proxy != "socks5h://127.0.0.1:9050" {
		t.Fatalf("implicit account proxy = %q, want socks5h://127.0.0.1:9050", acct.Proxy)
	}
}

func TestOnionLocalCAStillAllowsArbitraryOnionNames(t *testing.T) {
	input := `
ca internal {
	type local
}

certificate dev-onion {
	ca internal
	names dev.onion
}
`
	cfg, err := Read(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("local CA .onion Validate: %v", err)
	}
}

func TestOnionValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		wantErr string
	}{
		{
			name: "v2 onion rejected on ACME",
			config: `
certificate c {
	ca letsencrypt
	names facebookcorewwwi.onion
	challenge http-01 {
		listen "127.0.0.1:8080"
	}
}`,
			wantErr: "v2 .onion addresses are not supported",
		},
		{
			name: "bad v3 checksum rejected on ACME",
			config: `
certificate c {
	ca letsencrypt
	names 6anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion
	challenge http-01 {
		listen "127.0.0.1:8080"
	}
}`,
			wantErr: "checksum",
		},
		{
			name: "dns-01 forbidden for onion",
			config: `
provider p {
	type dns
	driver manual
}
certificate c {
	ca letsencrypt
	names ` + testOnionV3 + `
	challenge dns-01 {
		provider p
	}
}`,
			wantErr: "cannot use DNS challenges",
		},
		{
			name: "dns-persist-01 forbidden for onion",
			config: `
certificate c {
	ca letsencrypt
	names ` + testOnionV3 + `
	challenge dns-persist-01
}`,
			wantErr: "cannot use DNS challenges",
		},
		{
			name: "wildcard onion requires onion-csr-01",
			config: `
certificate c {
	ca letsencrypt
	names *.` + testOnionV3 + `
	challenge http-01 {
		listen "127.0.0.1:8080"
	}
}`,
			wantErr: "wildcard .onion identifiers require onion-csr-01",
		},
		{
			name: "onion-csr-01 forbids non-onion names",
			config: `
certificate c {
	ca letsencrypt
	names ` + testOnionV3 + ` example.com
	challenge onion-csr-01
	onion {
		hs-dir /var/lib/tor/c
	}
}`,
			wantErr: "all certificate names must be .onion",
		},
		{
			name: "onion-csr-01 requires onion block with key",
			config: `
certificate c {
	ca letsencrypt
	names ` + testOnionV3 + `
	challenge onion-csr-01
}`,
			wantErr: "requires an onion block with at least one hs-dir or secret-key",
		},
		{
			name: "onion block forbidden on local CA",
			config: `
ca localca {
	type local
}
certificate c {
	ca localca
	names ` + testOnionV3 + `
	onion {
		hs-dir /var/lib/tor/c
	}
}`,
			wantErr: "onion is only valid for acme certificates",
		},
		{
			name: "onion block forbidden without onion names",
			config: `
certificate c {
	ca letsencrypt
	names example.com
	challenge http-01 {
		listen "127.0.0.1:8080"
	}
	onion {
		hs-dir /var/lib/tor/c
	}
}`,
			wantErr: "certificate has no .onion names",
		},
		{
			name: "onion caa requires key",
			config: `
certificate c {
	ca letsencrypt
	names ` + testOnionV3 + `
	challenge http-01 {
		listen "127.0.0.1:8080"
	}
	onion {
		caa 0 issue "ca.example"
	}
}`,
			wantErr: "caa requires at least one hs-dir or secret-key",
		},
		{
			name: "onion caa bad tag",
			config: `
certificate c {
	ca letsencrypt
	names ` + testOnionV3 + `
	challenge onion-csr-01
	onion {
		hs-dir /var/lib/tor/c
		caa 0 "bad_tag" "ca.example"
	}
}`,
			wantErr: "ASCII alphanumeric",
		},
		{
			name: "tlsa rejected on onion cert",
			config: `
provider p {
	type dns
	driver powerdns
	api-url https://ns.example
	secret api-key {
		value secret
	}
}
certificate c {
	ca letsencrypt
	names ` + testOnionV3 + `
	challenge onion-csr-01
	onion {
		hs-dir /var/lib/tor/c
	}
	tlsa {
		provider p
		port 443
	}
}`,
			wantErr: "no DNS names that can own TLSA",
		},
		{
			name: "invalid proxy scheme on ca",
			config: `
ca custom {
	type acme
	directory https://ca.example/dir
	proxy ftp://127.0.0.1:21
}`,
			wantErr: "unsupported proxy scheme",
		},
		{
			name: "proxy forbidden on local ca",
			config: `
ca localca {
	type local
	proxy socks5h://127.0.0.1:9050
}`,
			wantErr: "proxy is only valid for acme ca",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Read(strings.NewReader(tc.config))
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			err = cfg.Validate()
			if err == nil {
				t.Fatalf("Validate succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate err = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
