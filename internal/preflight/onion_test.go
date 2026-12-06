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

package preflight

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/onion"
)

func makeTestHSDir(t *testing.T) (dir string, addr string) {
	t.Helper()
	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum512(seed[:])
	h[0] &= 248
	h[31] &= 63
	h[31] |= 64

	k, err := onion.NewKeyFromExpanded(h[:])
	if err != nil {
		t.Fatal(err)
	}

	dir = t.TempDir()
	header := []byte("== ed25519v1-secret: type0 ==\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(dir, "hs_ed25519_secret_key"), append(header, h[:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hostname"), []byte(k.Address()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, k.Address()
}

func TestCheckOnionKeysMatchAndMismatch(t *testing.T) {
	dir1, addr1 := makeTestHSDir(t)
	_, addr2 := makeTestHSDir(t)

	cfg := &config.Config{
		CAs: []*config.CA{{Name: "onion-ca", Type: "acme", Directory: "http://ca.example.onion/dir", Proxy: "socks5h://127.0.0.1:9050"}},
		Certificates: []*config.Certificate{{
			Name:      "site1",
			CA:        "onion-ca",
			Names:     []string{addr1, "www." + addr1, "*." + addr1},
			Challenge: config.ChallengeSpec{Type: "onion-csr-01"},
			Onion:     &config.OnionSpec{HSDirs: []string{dir1}},
		}},
	}
	if err := Check(cfg); err != nil {
		t.Fatalf("Check with matching hs-dir: %v", err)
	}

	// Mismatched .onion address must fail preflight.
	cfg.Certificates[0].Names = []string{addr2}
	err := Check(cfg)
	if err == nil || !strings.Contains(err.Error(), "do not match .onion address") {
		t.Fatalf("Check with mismatched key err = %v, want mismatch error", err)
	}

	// Dynamic secret-key command is skipped during static preflight.
	cfg.Certificates[0].Onion = &config.OnionSpec{
		SecretKeys: []config.SecretValue{{Command: []string{"/bin/false"}}},
	}
	if err := Check(cfg); err != nil {
		t.Fatalf("Check should not run command secret-key: %v", err)
	}
}

func TestOnionWarnings(t *testing.T) {
	dir1, addr1 := makeTestHSDir(t)
	dir2, addr2 := makeTestHSDir(t)

	cfg := &config.Config{
		CAs: []*config.CA{{Name: "ca1", Type: "acme", Directory: "https://ca.example/dir"}},
		Accounts: []*config.Account{{
			Name:      "shared",
			CA:        "ca1",
			Directory: "https://ca.example/dir",
			Email:     "ops@example.com",
		}},
		Certificates: []*config.Certificate{
			{
				Name:      "site1",
				Account:   "shared",
				Names:     []string{addr1, "clearnet.example.com"},
				Challenge: config.ChallengeSpec{Type: "http-01", Listen: "127.0.0.1:8080"},
				Onion:     &config.OnionSpec{HSDirs: []string{dir1}},
			},
			{
				Name:      "site2",
				Account:   "shared",
				Names:     []string{addr2},
				Challenge: config.ChallengeSpec{Type: "onion-csr-01"},
				Onion:     &config.OnionSpec{HSDirs: []string{dir2}},
			},
		},
	}

	warnings := Warnings(cfg)
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{
		"Certificate Transparency",
		"mixes .onion and non-.onion",
		"has no proxy configured",
		"sets an email contact",
		"shared by 2 distinct .onion services",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("Warnings missing %q;\ngot:\n%s", want, joined)
		}
	}

	// Best-practice config: separate proxied account without email only gets CT advisory.
	cleanCfg := &config.Config{
		CAs: []*config.CA{{Name: "ca1", Type: "acme", Directory: "http://ca.onion/dir", Proxy: "socks5h://127.0.0.1:9050"}},
		Accounts: []*config.Account{{
			Name:      "isolated",
			CA:        "ca1",
			Directory: "http://ca.onion/dir",
			Proxy:     "socks5h://127.0.0.1:9050",
		}},
		Certificates: []*config.Certificate{{
			Name:      "site1",
			Account:   "isolated",
			Names:     []string{addr1},
			Challenge: config.ChallengeSpec{Type: "onion-csr-01"},
			Onion:     &config.OnionSpec{HSDirs: []string{dir1}},
		}},
	}
	cleanWarnings := Warnings(cleanCfg)
	if len(cleanWarnings) != 1 || !strings.Contains(cleanWarnings[0], "Certificate Transparency") {
		t.Fatalf("clean onion warnings = %v, want only CT advisory", cleanWarnings)
	}
}
