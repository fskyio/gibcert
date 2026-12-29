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

package importer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func makeECKeyPEM(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestImportCertbotAccountAndCertLinked(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	acctID := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	acctDir := filepath.Join(src, "accounts", "acme-v02.api.letsencrypt.org", "directory", acctID)
	if err := os.MkdirAll(acctDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "private_key.json"), marshalRSAJWK(t, rsaKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "regr.json"), []byte(`{"uri":"https://acme-v02.api.letsencrypt.org/acme/acct/42","body":{"status":"valid","contact":["mailto:admin@example.com"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "meta.json"), []byte(`{"creation_dt":"2025-05-01T12:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	fc := makeCert(t, true, []string{"example.com", "www.example.com"}, time.Now().Add(60*24*time.Hour))
	writeCertbotDir(t, src, "example.com", fc, "[renewalparams]\naccount = "+acctID+"\nserver = https://acme-v02.api.letsencrypt.org/directory\n")

	// Auto-detect client and import both accounts and certificates.
	rep, err := ImportClient(context.Background(), store, ClientOptions{
		Path: src,
		Now:  time.Now(),
	})
	if err != nil {
		t.Fatalf("ImportClient: %v", err)
	}
	if !rep.Detected || rep.Client != "certbot" {
		t.Fatalf("detected=%v client=%q, want certbot", rep.Detected, rep.Client)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("results=%+v, want 2 (1 account + 1 cert)", rep.Results)
	}
	if rep.Results[0].Kind != KindAccount || rep.Results[0].Name != "letsencrypt" || rep.Results[0].Status != StatusImported {
		t.Fatalf("account result=%+v", rep.Results[0])
	}
	if rep.Results[1].Kind != KindCert || rep.Results[1].Name != "example.com" || rep.Results[1].Status != StatusImported {
		t.Fatalf("cert result=%+v", rep.Results[1])
	}

	acctMeta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil {
		t.Fatalf("LoadAccountMeta: %v", err)
	}
	if acctMeta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/42" || acctMeta.Email != "admin@example.com" {
		t.Fatalf("acctMeta=%+v", acctMeta)
	}
	storedAcctKey, err := storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !rsaKey.PublicKey.Equal(storedAcctKey.Public()) {
		t.Fatalf("stored account key mismatch: err=%v", err)
	}

	certMeta, err := store.LoadCertMeta("example.com")
	if err != nil {
		t.Fatalf("LoadCertMeta: %v", err)
	}
	if certMeta.Account != "letsencrypt" || certMeta.IssuerType != "imported" {
		t.Fatalf("certMeta=%+v, want Account=letsencrypt IssuerType=imported", certMeta)
	}

	// Generated config snippet must parse and validate once a challenge is present.
	fullCfg := rep.ConfigSnippet + "\nchallenge http-01 {\n  webroot /tmp\n}\n"
	parsed, err := config.Read(strings.NewReader(fullCfg))
	if err != nil {
		t.Fatalf("config.Read(ConfigSnippet) failed: %v\nsnippet:\n%s", err, rep.ConfigSnippet)
	}
	if len(parsed.Accounts) != 1 || parsed.Accounts[0].Name != "letsencrypt" || parsed.Accounts[0].Email != "admin@example.com" {
		t.Fatalf("parsed accounts=%+v", parsed.Accounts)
	}
	if len(parsed.Certificates) != 1 || parsed.Certificates[0].Account != "letsencrypt" || len(parsed.Certificates[0].Names) != 2 {
		t.Fatalf("parsed certs=%+v", parsed.Certificates)
	}
}

func TestImportACMEShNestedAndLegacyAccounts(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	k, keyPEM := makeECKeyPEM(t, elliptic.P256())
	caDir := filepath.Join(src, "ca", "acme-v02.api.letsencrypt.org", "directory")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "account.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.conf"), []byte("ACCOUNT_URL='https://acme-v02.api.letsencrypt.org/acme/acct/77'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "account.json"), []byte(`{"status":"valid","contact":["mailto:sh@example.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	fc := makeCert(t, true, []string{"example.com"}, time.Now().Add(60*24*time.Hour))
	writeACMEShDir(t, src, "example.com_ecc", "example.com", fc, "Le_API='https://acme-v02.api.letsencrypt.org/directory'\n")

	rep, err := ImportClient(context.Background(), store, ClientOptions{Path: src, Now: time.Now()})
	if err != nil {
		t.Fatalf("ImportClient acme.sh: %v", err)
	}
	if !rep.Detected || rep.Client != "acme.sh" {
		t.Fatalf("detected=%v client=%q, want acme.sh", rep.Detected, rep.Client)
	}
	acctMeta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil || acctMeta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/77" || acctMeta.Email != "sh@example.com" {
		t.Fatalf("acctMeta=%+v err=%v", acctMeta, err)
	}
	storedKey, err := storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !k.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("stored key mismatch: err=%v", err)
	}
	certMeta, err := store.LoadCertMeta("example.com-ecc")
	if err != nil || certMeta.Account != "letsencrypt" {
		t.Fatalf("certMeta=%+v err=%v", certMeta, err)
	}
}

func TestImportDehydratedAccountAndCert(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	k, keyPEM := makeECKeyPEM(t, elliptic.P384())
	// Dehydrated encodes CA URL with trailing newline in base64url.
	encoded := base64.RawURLEncoding.EncodeToString([]byte("https://acme-v02.api.letsencrypt.org/directory\n"))
	acctDir := filepath.Join(src, "accounts", encoded)
	if err := os.MkdirAll(acctDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "account_key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "account_id.json"), []byte(`{"url":"https://acme-v02.api.letsencrypt.org/acme/acct/88"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "registration_info.json"), []byte(`{"status":"valid","contact":["mailto:deh@example.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	fc := makeCert(t, true, []string{"example.com"}, time.Now().Add(60*24*time.Hour))
	writeDehydratedDir(t, src, "example.com", fc, `CA="letsencrypt"`+"\n")

	rep, err := ImportClient(context.Background(), store, ClientOptions{Path: src, Now: time.Now()})
	if err != nil {
		t.Fatalf("ImportClient dehydrated: %v", err)
	}
	if !rep.Detected || rep.Client != "dehydrated" {
		t.Fatalf("detected=%v client=%q, want dehydrated", rep.Detected, rep.Client)
	}
	acctMeta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil || acctMeta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/88" || acctMeta.Email != "deh@example.com" {
		t.Fatalf("acctMeta=%+v err=%v", acctMeta, err)
	}
	storedKey, err := storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !k.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("stored key mismatch: err=%v", err)
	}
	certMeta, err := store.LoadCertMeta("example.com")
	if err != nil || certMeta.Account != "letsencrypt" {
		t.Fatalf("certMeta=%+v err=%v", certMeta, err)
	}
}

func TestImportLegoAccountCertAndTrailingNewlineFix(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	k, keyPEM := makeECKeyPEM(t, elliptic.P256())
	userDir := filepath.Join(src, "accounts", "acme-v02.api.letsencrypt.org", "lego@example.com")
	if err := os.MkdirAll(filepath.Join(userDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "keys", "lego@example.com.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "account.json"), []byte(`{
		"email": "lego@example.com",
		"registration": {
			"uri": "https://acme-v02.api.letsencrypt.org/acme/acct/55",
			"body": {"status": "valid", "contact": ["mailto:lego@example.com"]}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write single leaf cert with trailing blank lines plus companion issuer.crt
	// (regression test for whitespace after the first PEM block).
	fc := makeCert(t, true, []string{"example.com"}, time.Now().Add(60*24*time.Hour))
	certsDir := filepath.Join(src, "certificates")
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "example.com.crt"), append(append([]byte{}, fc.leafPEM...), []byte("\n\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "example.com.key"), fc.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "example.com.issuer.crt"), fc.leafPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "example.com.json"), []byte(`{"certStableUrl":"https://acme-v02.api.letsencrypt.org/acme/cert/1234"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ImportClient(context.Background(), store, ClientOptions{Path: src, Now: time.Now()})
	if err != nil {
		t.Fatalf("ImportClient lego: %v", err)
	}
	if !rep.Detected || rep.Client != "lego" {
		t.Fatalf("detected=%v client=%q, want lego", rep.Detected, rep.Client)
	}
	acctMeta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil || acctMeta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/55" || acctMeta.Email != "lego@example.com" {
		t.Fatalf("acctMeta=%+v err=%v", acctMeta, err)
	}
	storedKey, err := storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !k.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("stored key mismatch: err=%v", err)
	}
	certMeta, err := store.LoadCertMeta("example.com")
	if err != nil || certMeta.Account != "letsencrypt" || certMeta.Directory != "https://acme-v02.api.letsencrypt.org/directory" {
		t.Fatalf("certMeta=%+v err=%v", certMeta, err)
	}
}

func TestImportLegoV5LayoutAndCustomServerDirectory(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	k, keyPEM := makeECKeyPEM(t, elliptic.P384())
	userDir := filepath.Join(src, "accounts", "ca.corp.example_9000", "lego@corp.example")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "lego@corp.example.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "account.json"), []byte(`{
		"id": "lego@corp.example",
		"email": "lego@corp.example",
		"server": "https://ca.corp.example:9000/dir",
		"registration": {
			"status": "valid",
			"contact": ["mailto:lego@corp.example"],
			"accountURL": "https://ca.corp.example:9000/acme/acct/99"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	fc := makeCert(t, true, []string{"app.corp.example"}, time.Now().Add(60*24*time.Hour))
	certsDir := filepath.Join(src, "certificates")
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "app.corp.example.crt"), fc.leafPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "app.corp.example.key"), fc.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "app.corp.example.json"), []byte(`{"certStableUrl":"https://ca.corp.example:9000/acme/cert/7"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ImportClient(context.Background(), store, ClientOptions{Path: src, Now: time.Now()})
	if err != nil {
		t.Fatalf("ImportClient lego v5: %v", err)
	}
	if !rep.Detected || rep.Client != "lego" {
		t.Fatalf("detected=%v client=%q, want lego", rep.Detected, rep.Client)
	}
	acctMeta, err := store.LoadAccountMeta("ca.corp.example-9000")
	if err != nil || acctMeta.URL != "https://ca.corp.example:9000/acme/acct/99" || acctMeta.Directory != "https://ca.corp.example:9000/dir" || acctMeta.Email != "lego@corp.example" {
		t.Fatalf("acctMeta=%+v err=%v", acctMeta, err)
	}
	storedKey, err := storage.ReadKey(store.AccountKeyPath("ca.corp.example-9000"))
	if err != nil || !k.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("stored key mismatch: err=%v", err)
	}
	certMeta, err := store.LoadCertMeta("app.corp.example")
	if err != nil || certMeta.Account != "ca.corp.example-9000" || certMeta.Directory != "https://ca.corp.example:9000/dir" {
		t.Fatalf("certMeta=%+v err=%v", certMeta, err)
	}
}

func TestImportCaddyAccountAndCert(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	k, keyPEM := makeECKeyPEM(t, elliptic.P256())
	userDir := filepath.Join(src, "acme", "acme-v02.api.letsencrypt.org-directory", "users", "ops@example.com")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "ops@example.com.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "ops@example.com.json"), []byte(`{"status":"valid","contact":["mailto:ops@example.com"],"location":"https://acme-v02.api.letsencrypt.org/acme/acct/66"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	fc := makeCert(t, true, []string{"caddy.example"}, time.Now().Add(60*24*time.Hour))
	domDir := filepath.Join(src, "certificates", "acme-v02.api.letsencrypt.org-directory", "caddy.example")
	if err := os.MkdirAll(domDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(domDir, "caddy.example.crt"), fc.leafPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(domDir, "caddy.example.key"), fc.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ImportClient(context.Background(), store, ClientOptions{Path: src, Now: time.Now()})
	if err != nil {
		t.Fatalf("ImportClient caddy: %v", err)
	}
	if !rep.Detected || rep.Client != "caddy" {
		t.Fatalf("detected=%v client=%q, want caddy", rep.Detected, rep.Client)
	}
	acctMeta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil || acctMeta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/66" || acctMeta.Email != "ops@example.com" {
		t.Fatalf("acctMeta=%+v err=%v", acctMeta, err)
	}
	storedKey, err := storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !k.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("stored key mismatch: err=%v", err)
	}
	certMeta, err := store.LoadCertMeta("caddy.example")
	if err != nil || certMeta.Account != "letsencrypt" {
		t.Fatalf("certMeta=%+v err=%v", certMeta, err)
	}
}

func TestImportUacmeAccountAndCertWithFallbackDirectory(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	k, keyPEM := makeECKeyPEM(t, elliptic.P256())
	if err := os.MkdirAll(filepath.Join(src, "private", "uacme.example"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "uacme.example"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "private", "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	fc := makeCert(t, true, []string{"uacme.example"}, time.Now().Add(60*24*time.Hour))
	if err := os.WriteFile(filepath.Join(src, "uacme.example", "cert.pem"), fc.leafPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "private", "uacme.example", "key.pem"), fc.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ImportClient(context.Background(), store, ClientOptions{
		Path:      src,
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
		Now:       time.Now(),
	})
	if err != nil {
		t.Fatalf("ImportClient uacme: %v", err)
	}
	if !rep.Detected || rep.Client != "uacme" {
		t.Fatalf("detected=%v client=%q, want uacme", rep.Detected, rep.Client)
	}
	acctMeta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil || acctMeta.Directory != "https://acme-v02.api.letsencrypt.org/directory" || acctMeta.URL != "" {
		t.Fatalf("acctMeta=%+v err=%v", acctMeta, err)
	}
	storedKey, err := storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !k.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("stored key mismatch: err=%v", err)
	}
	certMeta, err := store.LoadCertMeta("uacme.example")
	if err != nil || certMeta.Account != "letsencrypt" {
		t.Fatalf("certMeta=%+v err=%v", certMeta, err)
	}
}

func TestImportConfigMatchingFiltersAndMap(t *testing.T) {
	src := t.TempDir()
	store := storage.New(t.TempDir())

	_, key1 := makeECKeyPEM(t, elliptic.P256())
	_, key2 := makeECKeyPEM(t, elliptic.P256())
	leDir := filepath.Join(src, "ca", "acme-v02.api.letsencrypt.org", "directory")
	zDir := filepath.Join(src, "ca", "acme.zerossl.com", "v2", "DV90")
	for _, d := range []string{leDir, zDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(leDir, "account.key"), key1, 0o600)
	_ = os.WriteFile(filepath.Join(leDir, "ca.conf"), []byte("ACCOUNT_URL='https://acme-v02.api.letsencrypt.org/acme/acct/1'\n"), 0o600)
	_ = os.WriteFile(filepath.Join(leDir, "account.json"), []byte(`{"status":"valid","contact":["mailto:prod@example.com"]}`), 0o600)
	_ = os.WriteFile(filepath.Join(zDir, "account.key"), key2, 0o600)
	_ = os.WriteFile(filepath.Join(zDir, "ca.conf"), []byte("ACCOUNT_URL='https://acme.zerossl.com/v2/DV90/acct/2'\n"), 0o600)
	_ = os.WriteFile(filepath.Join(zDir, "account.json"), []byte(`{"status":"valid","contact":["mailto:zero@example.com"]}`), 0o600)

	fc := makeCert(t, true, []string{"web.example"}, time.Now().Add(60*24*time.Hour))
	writeACMEShDir(t, src, "web.example", "web.example", fc, "Le_API='https://acme-v02.api.letsencrypt.org/directory'\n")

	cfg := &config.Config{
		Accounts: []*config.Account{
			{Name: "prod-le", CA: "letsencrypt", Directory: "https://acme-v02.api.letsencrypt.org/directory", Email: "prod@example.com"},
		},
	}

	// Config matches prod-le, --except drops zerossl, --map renames cert.
	rep, err := ImportClient(context.Background(), store, ClientOptions{
		Client: "acme.sh",
		Path:   src,
		Config: cfg,
		Except: []string{"account/zerossl"},
		Map:    map[string]string{"web.example": "frontend"},
		Now:    time.Now(),
	})
	if err != nil {
		t.Fatalf("ImportClient: %v", err)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("results=%+v, want 2", rep.Results)
	}
	if rep.Results[0].Name != "prod-le" || rep.Results[0].NameReason != "matched config" {
		t.Fatalf("account result=%+v, want prod-le [matched config]", rep.Results[0])
	}
	if rep.Results[1].Name != "frontend" {
		t.Fatalf("cert result=%+v, want frontend", rep.Results[1])
	}
	certMeta, err := store.LoadCertMeta("frontend")
	if err != nil || certMeta.Account != "prod-le" {
		t.Fatalf("certMeta=%+v err=%v", certMeta, err)
	}

	// Unmatched --only returns error.
	if _, err := ImportClient(context.Background(), store, ClientOptions{
		Client: "acme.sh",
		Path:   src,
		Only:   []string{"does-not-exist"},
	}); err == nil {
		t.Fatal("expected error for unmatched --only")
	}

	// Unmatched --except returns error.
	if _, err := ImportClient(context.Background(), store, ClientOptions{
		Client: "acme.sh",
		Path:   src,
		Except: []string{"does-not-exist"},
	}); err == nil {
		t.Fatal("expected error for unmatched --except")
	}
}

func TestDetectClientAmbiguousAndEmpty(t *testing.T) {
	empty := t.TempDir()
	if _, err := DetectClient(empty); err == nil {
		t.Fatal("expected error for empty directory")
	}

	ambig := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ambig, "live"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ambig, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := DetectClient(ambig); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("expected ambiguous error, got %v", err)
	}
}

func TestRenderConfigSnippetCustomCA(t *testing.T) {
	fc := makeCert(t, false, []string{"int.example", "alt.example"}, time.Now().Add(60*24*time.Hour))
	snippet := RenderConfigSnippet(
		[]ConfigSnippetAccount{{Name: "corp", Directory: "https://acme.corp.example/dir", Email: "pki@corp.example"}},
		[]ConfigSnippetCert{{Name: "int.example", Account: "corp", Directory: "https://acme.corp.example/dir", CertPEM: fc.leafPEM}},
		nil,
	)
	fullCfg := snippet + "\nchallenge http-01 {\n  webroot /tmp\n}\n"
	parsed, err := config.Read(strings.NewReader(fullCfg))
	if err != nil {
		t.Fatalf("config.Read custom CA snippet failed: %v\nsnippet:\n%s", err, snippet)
	}
	if len(parsed.CAs) != 1 || parsed.CAs[0].Directory != "https://acme.corp.example/dir" {
		t.Fatalf("parsed CAs=%+v", parsed.CAs)
	}
	if len(parsed.Accounts) != 1 || parsed.Accounts[0].CA != parsed.CAs[0].Name {
		t.Fatalf("parsed accounts=%+v", parsed.Accounts)
	}
	if len(parsed.Certificates) != 1 || parsed.Certificates[0].Key.Type != "rsa" || parsed.Certificates[0].Key.Bits != 2048 {
		t.Fatalf("parsed certs=%+v", parsed.Certificates)
	}
}
