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

package acmeclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/acme"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func TestRevocationReasonAndKnownReason(t *testing.T) {
	tests := []struct {
		reason string
		code   int
		known  bool
	}{
		{"unspecified", acme.ReasonUnspecified, true},
		{"key-compromise", acme.ReasonKeyCompromise, true},
		{"ca-compromise", acme.ReasonCACompromise, true},
		{"affiliation-changed", acme.ReasonAffiliationChanged, true},
		{"superseded", acme.ReasonSuperseded, true},
		{"cessation-of-operation", acme.ReasonCessationOfOperation, true},
		{"certificate-hold", acme.ReasonCertificateHold, true},
		{"privilege-withdrawn", acme.ReasonPrivilegeWithdrawn, true},
		{"aa-compromise", acme.ReasonAACompromise, true},
		{"mystery", acme.ReasonUnspecified, false},
	}
	for _, tt := range tests {
		t.Run(tt.reason, func(t *testing.T) {
			if got := RevocationReason(tt.reason); got != tt.code {
				t.Fatalf("RevocationReason got %d, want %d", got, tt.code)
			}
			if got := KnownRevocationReason(tt.reason); got != tt.known {
				t.Fatalf("KnownRevocationReason got %v, want %v", got, tt.known)
			}
		})
	}
}

func TestReadLeafCert(t *testing.T) {
	dir := t.TempDir()
	certPath := dir + "/cert.pem"
	cert := testCertDER(t, "example.com", nil, nil)
	if err := storage.WriteSingleCertDER(certPath, cert.der, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readLeafCert(certPath)
	if err != nil {
		t.Fatalf("readLeafCert: %v", err)
	}
	if got.SerialNumber.Cmp(cert.cert.SerialNumber) != 0 {
		t.Fatalf("serial got %s, want %s", got.SerialNumber, cert.cert.SerialNumber)
	}

	badPath := dir + "/bad.pem"
	if err := os.WriteFile(badPath, []byte("not pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readLeafCert(badPath); err == nil {
		t.Fatal("readLeafCert accepted non-PEM input")
	}
	if _, err := readLeafCert(dir + "/missing.pem"); err == nil {
		t.Fatal("readLeafCert accepted missing file")
	}
}

func TestRevokeUpdatesMetadata(t *testing.T) {
	var revokeCalls int
	reply := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-value")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   srv.URL + "/nonce",
				"newAccount": srv.URL + "/new-account",
				"newOrder":   srv.URL + "/new-order",
				"revokeCert": srv.URL + "/revoke",
				"keyChange":  srv.URL + "/key-change",
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/revoke":
			revokeCalls++
			if r.Method != http.MethodPost {
				t.Fatalf("revoke method got %s", r.Method)
			}
			_, _ = io.Copy(io.Discard, r.Body)
			reply(w)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	key, err := storage.GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(store.AccountDir("default"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(store.AccountKeyPath("default"), key); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAccountMeta("default", storage.AccountMeta{
		URL:       srv.URL + "/acct/1",
		Email:     "admin@example.com",
		Directory: srv.URL + "/directory",
	}); err != nil {
		t.Fatal(err)
	}

	cert := testCertDER(t, "example.com", nil, nil)
	paths := store.CertPaths("example.com")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteSingleCertDER(paths.Cert, cert.der, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Revoke(context.Background(), store, "example.com", "default", srv.URL+"/directory", "key-compromise"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if revokeCalls != 1 {
		t.Fatalf("revoke calls got %d, want 1", revokeCalls)
	}
	meta, err := store.LoadCertMeta("example.com")
	if err != nil {
		t.Fatalf("LoadCertMeta: %v", err)
	}
	if meta.RevokedAt == nil || meta.RevocationReason != "key-compromise" {
		t.Fatalf("revocation metadata got %#v", meta)
	}
	if meta.Account != "default" || meta.Directory != srv.URL+"/directory" || !meta.Revoked(cert.cert.SerialNumber.String()) || meta.SerialNumber == "" {
		t.Fatalf("fallback metadata got %#v", meta)
	}

	// Revoking a certificate with pending optional alternates clears them.
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		Name:               "example.com",
		Account:            "default",
		Directory:          srv.URL + "/directory",
		OptionalAlternates: []storage.CertOptionalAlternate{{URL: srv.URL + "/landmark"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := Revoke(context.Background(), store, "example.com", "default", srv.URL+"/directory", "superseded"); err != nil {
		t.Fatalf("second Revoke: %v", err)
	}
	meta, err = store.LoadCertMeta("example.com")
	if err != nil {
		t.Fatalf("LoadCertMeta: %v", err)
	}
	if len(meta.OptionalAlternates) != 0 {
		t.Fatalf("OptionalAlternates after revoke = %+v, want empty", meta.OptionalAlternates)
	}

	// The CA has revoked the certificate, but that was never recorded. The
	// metadata still describes an earlier certificate.
	if err := store.SaveCertMeta("example.com", storage.CertMeta{SerialNumber: "earlier", Names: []string{"earlier.example.com"}}); err != nil {
		t.Fatal(err)
	}
	reply = func(w http.ResponseWriter) { acmeProblem(w, http.StatusBadRequest, "alreadyRevoked") }
	if err := Revoke(context.Background(), store, "example.com", "default", srv.URL+"/directory", "superseded"); err != nil {
		t.Fatalf("Revoke of an already revoked certificate: %v", err)
	}
	if meta, err = store.LoadCertMeta("example.com"); err != nil || meta.SerialNumber != cert.cert.SerialNumber.String() || meta.RevokedAt == nil {
		t.Fatalf("metadata after alreadyRevoked = %+v, %v", meta, err)
	}

	// Any other refusal means that the certificate is still valid.
	meta.RevokedAt = nil
	if err := store.SaveCertMeta("example.com", *meta); err != nil {
		t.Fatal(err)
	}
	reply = func(w http.ResponseWriter) { acmeProblem(w, http.StatusForbidden, "unauthorized") }
	if err := Revoke(context.Background(), store, "example.com", "default", srv.URL+"/directory", "superseded"); err == nil {
		t.Fatal("Revoke ignored the refusal")
	}
	if meta, err = store.LoadCertMeta("example.com"); err != nil || meta.RevokedAt != nil {
		t.Fatalf("metadata after a refusal = %+v, %v", meta, err)
	}
}

// The request has to prove possession of the certificate key and nothing else:
// a jwk instead of a kid, and no use of an account.
func TestRevokeWithCertKey(t *testing.T) {
	type jws struct{ Protected, Payload string }
	var (
		mu      sync.Mutex
		paths   []string
		request jws
		refusal string // problem type to refuse with
	)
	seen := func() ([]string, jws) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(paths), request
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		w.Header().Set("Replay-Nonce", "nonce-value")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   srv.URL + "/nonce",
				"newAccount": srv.URL + "/new-account",
				"newOrder":   srv.URL + "/new-order",
				"revokeCert": srv.URL + "/revoke",
			})
		case "/nonce":
		case "/revoke":
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if refusal != "" {
				acmeProblem(w, http.StatusBadRequest, refusal)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	directory := srv.URL + "/directory"
	decode := func(part string, v any) {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(part)
		if err == nil {
			err = json.Unmarshal(raw, v)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// save stores a certificate for certKey next to storedKey. The CA refuses
	// to revoke it if refuse is not empty.
	save := func(t *testing.T, certKey, storedKey crypto.Signer, refuse string) (*storage.Store, *x509.Certificate) {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{"example.com"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, certKey.Public(), certKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		store := storage.New(t.TempDir())
		stored := store.CertPaths("example.com")
		if err := os.MkdirAll(stored.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(storage.WriteSingleCertDER(stored.Cert, der, 0o644), storage.WriteKey(stored.Key, storedKey)); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		paths, refusal = nil, refuse
		return store, cert
	}
	generate := func(spec config.KeySpec) crypto.Signer {
		t.Helper()
		key, err := storage.GenerateKey(spec)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}

	for alg, spec := range map[string]config.KeySpec{
		"ES384": {},
		"ES256": {Type: "ecdsa", Curve: "p256"},
		"RS256": {Type: "rsa", Bits: 2048},
	} {
		t.Run(alg, func(t *testing.T) {
			key := generate(spec)
			store, cert := save(t, key, key, "")
			if err := RevokeWithCertKey(context.Background(), store, "example.com", directory, "superseded", nil); err != nil {
				t.Fatal(err)
			}
			var head struct {
				Alg, Kid, URL string
				JWK           struct{ X, N string }
			}
			_, request := seen()
			decode(request.Protected, &head)
			var public []byte
			switch pub := key.Public().(type) {
			case *ecdsa.PublicKey:
				public = pub.X.FillBytes(make([]byte, (pub.Params().BitSize+7)/8))
			case *rsa.PublicKey:
				public = pub.N.Bytes()
			}
			if head.Alg != alg || head.Kid != "" || head.URL != srv.URL+"/revoke" || head.JWK.X+head.JWK.N != base64.RawURLEncoding.EncodeToString(public) {
				t.Fatalf("protected header %+v is not for the certificate key", head)
			}
			var body struct {
				Certificate string
				Reason      int
			}
			decode(request.Payload, &body)
			if body.Certificate != base64.RawURLEncoding.EncodeToString(cert.Raw) || body.Reason != acme.ReasonSuperseded {
				t.Fatalf("payload = %+v", body)
			}
			meta, err := store.LoadCertMeta("example.com")
			if err != nil {
				t.Fatal(err)
			}
			if !meta.Revoked("7") || meta.RevocationReason != "superseded" || !meta.KeyRetired() || meta.Account != "" || meta.Directory != directory {
				t.Fatalf("metadata = %+v", meta)
			}
		})
	}

	t.Run("key stays retired", func(t *testing.T) {
		key := generate(config.KeySpec{})
		store, cert := save(t, key, key, "")
		if err := RevokeWithCertKey(context.Background(), store, "example.com", directory, "superseded", nil); err != nil {
			t.Fatal(err)
		}
		if err := recordRevocation(store, "example.com", "default", directory, "superseded", cert, false); err != nil {
			t.Fatal(err)
		}
		if meta, err := store.LoadCertMeta("example.com"); err != nil || !meta.KeyRetired() {
			t.Fatalf("metadata = %+v, %v", meta, err)
		}
	})

	t.Run("refused", func(t *testing.T) {
		key := generate(config.KeySpec{})
		store, _ := save(t, key, key, "badRevocationReason")
		err := RevokeWithCertKey(context.Background(), store, "example.com", directory, "aa-compromise", nil)
		if err == nil || !strings.Contains(err.Error(), "badRevocationReason") || !strings.Contains(err.Error(), directory) {
			t.Fatalf("err = %v", err)
		}
		if _, err := store.LoadCertMeta("example.com"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a refused revocation was recorded: %v", err)
		}
	})

	t.Run("another key", func(t *testing.T) {
		store, _ := save(t, generate(config.KeySpec{}), generate(config.KeySpec{}), "")
		err := RevokeWithCertKey(context.Background(), store, "example.com", directory, "unspecified", nil)
		if err == nil || !strings.Contains(err.Error(), "is not the key of its cert.pem") {
			t.Fatalf("err = %v", err)
		}
		if paths, _ := seen(); len(paths) != 0 {
			t.Fatalf("the CA got requests for %v", paths)
		}
	})

	t.Run("ML-DSA", func(t *testing.T) {
		key := generate(config.KeySpec{Type: "mldsa44"})
		store, _ := save(t, key, key, "")
		err := RevokeWithCertKey(context.Background(), store, "example.com", directory, "unspecified", nil)
		if err == nil || !strings.Contains(err.Error(), "only RSA and ECDSA") {
			t.Fatalf("err = %v", err)
		}
		if paths, _ := seen(); slices.Contains(paths, "/revoke") {
			t.Fatal("the CA got a revocation request")
		}
	})
}
