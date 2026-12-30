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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/plan"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// A scheduled renew deploys the stored certificate right away and adds the
// optional chain in a later run, however long the CA takes to provide it.
func TestRenewDeploysOptionalAlternateWhenAvailable(t *testing.T) {
	status, requests := http.StatusAccepted, 0
	var alternate string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Replay-Nonce", "nonce-value")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newOrder": srv.URL + "/new-order"})
		case "/nonce":
		case "/alternate":
			requests++
			w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(status)
			if status == http.StatusOK {
				_, _ = io.WriteString(w, alternate)
			}
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	p := localConfigPaths(t)
	deployed := filepath.Join(filepath.Dir(p.Config), "deploy", "list.pem")
	if err := os.WriteFile(p.Config, fmt.Appendf(nil, `ca test {
  type acme
  directory %s/directory
}
certificate example.com {
  ca test
  names example.com
  challenge http-01 {
    webroot /tmp
  }
  deploy local {
    credential-list %s
  }
}
`, srv.URL, deployed), 0o644); err != nil {
		t.Fatal(err)
	}

	key, err := storage.GenerateKey(config.KeySpec{})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	path := func(properties ...byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties})) +
			string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	first := path(0, 0)
	alternate = path(0, 5, 0, 0, 0, 1, 1)

	store := storage.New(p.State)
	accountKey, err := storage.GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAccountMeta("ca:test", storage.AccountMeta{URL: srv.URL + "/acct/1", Directory: srv.URL + "/directory"}); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(store.AccountKeyPath("ca:test"), accountKey); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		Name: "example.com", Account: "ca:test", CA: "test", IssuerType: "acme", Directory: srv.URL + "/directory",
		Names: []string{"example.com"}, SerialNumber: "7", NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter,
		OptionalAlternates: []storage.CertOptionalAlternate{{URL: srv.URL + "/alternate"}},
	}); err != nil {
		t.Fatal(err)
	}
	paths := store.CertPaths("example.com")
	if err := storage.WriteKey(paths.Key, key); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{paths.Cert, paths.Fullchain} {
		if err := storage.WriteSingleCertDER(file, der, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.WriteFileAtomic(paths.CredentialList, []byte(first), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, step := range []struct {
		name         string
		status       int
		elapsed      bool // the CA's Retry-After has passed
		wantRequests int
		wantDeployed string
	}{
		{"not available yet", http.StatusAccepted, false, 1, first},
		{"before Retry-After", http.StatusOK, false, 1, first},
		{"CA fails", http.StatusNotFound, true, 2, first},
		{"available", http.StatusOK, false, 3, alternate + first},
		{"nothing left to fetch", http.StatusOK, false, 3, alternate + first},
	} {
		status = step.status
		if step.elapsed {
			meta, err := store.LoadCertMeta("example.com")
			if err != nil || len(meta.OptionalAlternates) != 1 || meta.OptionalAlternates[0].RetryAfter == nil {
				t.Fatalf("%s: pending alternates = %+v, %v", step.name, meta, err)
			}
			past := time.Now().Add(-time.Minute)
			meta.OptionalAlternates[0].RetryAfter = &past
			if err := store.SaveCertMeta("example.com", *meta); err != nil {
				t.Fatal(err)
			}
		}
		if out, errOut, code := captureCommand(t, func() int { return cmdRenew(p, []string{"--no-jitter"}) }); code != 0 {
			t.Fatalf("%s: renew: code=%d stdout=%q stderr=%q", step.name, code, out, errOut)
		}
		if requests != step.wantRequests {
			t.Fatalf("%s: %d requests for the alternate, want %d", step.name, requests, step.wantRequests)
		}
		if got, err := os.ReadFile(deployed); err != nil || string(got) != step.wantDeployed {
			t.Fatalf("%s: deployed list = %q, %v; want %q", step.name, got, err, step.wantDeployed)
		}
		cfg, err := loadCfg(p)
		if err != nil {
			t.Fatal(err)
		}
		if pl, err := plan.Compute(cfg, store, time.Now()); err != nil || !pl.Empty() {
			t.Fatalf("%s: plan after renew = %+v, %v; want empty", step.name, pl.Actions, err)
		}
	}
}

func TestShowOptionalAlternatesAndOrphanCredentialList(t *testing.T) {
	p := localConfigPaths(t)
	if err := os.WriteFile(p.Config, []byte(`ca test {
  type acme
  directory https://ca.example/directory
}
certificate example.com {
  ca test
  names example.com
  challenge http-01 {
    webroot /tmp
  }
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	store := storage.New(p.State)
	now := time.Now()
	paths := store.CertPaths("example.com")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteFileAtomic(paths.CredentialList, []byte("list\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		Name:               "example.com",
		IssuerType:         "acme",
		OptionalAlternates: []storage.CertOptionalAlternate{{URL: "https://ca.example/landmark"}},
	}); err != nil {
		t.Fatal(err)
	}

	out, _, code := captureCommand(t, func() int { return cmdShow(p, []string{"example.com"}) })
	if code != 0 || !strings.Contains(out, "credential-list:") || !strings.Contains(out, "pending:   optional certificate chain") {
		t.Fatalf("show active cert: code=%d out=%q", code, out)
	}

	// Revoked certificates never fetch optional alternates, so show omits them.
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		Name:               "example.com",
		IssuerType:         "acme",
		RevokedAt:          &now,
		OptionalAlternates: []storage.CertOptionalAlternate{{URL: "https://ca.example/landmark"}},
	}); err != nil {
		t.Fatal(err)
	}
	out, _, code = captureCommand(t, func() int { return cmdShow(p, []string{"example.com"}) })
	if code != 0 || strings.Contains(out, "pending:") {
		t.Fatalf("show revoked cert should omit pending alternates: code=%d out=%q", code, out)
	}

	// Orphaned certificates still display canonical credential-list when present.
	orphanPaths := store.CertPaths("orphan.example")
	if err := os.MkdirAll(orphanPaths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteFileAtomic(orphanPaths.CredentialList, []byte("list\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta("orphan.example", storage.CertMeta{Name: "orphan.example", IssuerType: "acme"}); err != nil {
		t.Fatal(err)
	}
	out, _, code = captureCommand(t, func() int { return cmdShow(p, []string{"orphan.example"}) })
	if code != 0 || !strings.Contains(out, "credential-list: "+orphanPaths.CredentialList) {
		t.Fatalf("show orphan cert should list credential-list: code=%d out=%q", code, out)
	}
}
