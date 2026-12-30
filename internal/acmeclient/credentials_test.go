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
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func propertiesPEM(list ...byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: list}))
}

func TestIssueStoresCredentialList(t *testing.T) {
	// A property gibcert does not know must reach the TLS server unchanged.
	properties := propertiesPEM(0, 5, 0, 99, 0, 1, 7)
	for _, tc := range []struct {
		name        string
		respond     func(chain [][]byte) string
		wantList    func(chain [][]byte) string
		wantPending int
	}{
		{"properties",
			func(chain [][]byte) string { return properties + string(pemChain(chain[0])) },
			func(chain [][]byte) string { return properties + string(pemChain(chain[0])) }, 1},
		// The Merkle Tree CA is the trust anchor, which the format leaves out.
		{"plain chain",
			func(chain [][]byte) string { return string(pemChain(chain...)) },
			func(chain [][]byte) string { return propertiesPEM(0, 0) + string(pemChain(chain[0])) }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, cert := seedIssueState(t, "reused")
			cert.Key = config.KeySpec{Type: "mldsa44"}
			var chain [][]byte
			client, _ := fakeIssueClient(t, nil, func(csr *x509.CertificateRequest) []byte {
				chain = merkleTreeChain(t, csr, "")
				return []byte(tc.respond(chain))
			})
			if err := Issue(context.Background(), client, cert, store, &config.Config{}, IssueOptions{Out: io.Discard}); err != nil {
				t.Fatalf("Issue: %v", err)
			}
			paths := store.CertPaths(cert.Name)
			if got, err := os.ReadFile(paths.CredentialList); err != nil || string(got) != tc.wantList(chain) {
				t.Fatalf("credential list = %q, %v; want %q", got, err, tc.wantList(chain))
			}
			// Servers without support for properties load this file.
			if got, err := os.ReadFile(paths.Fullchain); err != nil || strings.Contains(string(got), "PROPERTIES") {
				t.Fatalf("fullchain = %q, %v; want certificates only", got, err)
			}
			meta, err := store.LoadCertMeta(cert.Name)
			if err != nil || len(meta.OptionalAlternates) != tc.wantPending {
				t.Fatalf("pending alternates = %+v, %v; want %d", meta.OptionalAlternates, err, tc.wantPending)
			}
		})
	}
}

func TestFetchOptionalAlternates(t *testing.T) {
	key, err := storage.GenerateKey(config.KeySpec{Type: "mldsa44"})
	if err != nil {
		t.Fatal(err)
	}
	csr := &x509.CertificateRequest{PublicKey: key.Public(), DNSNames: []string{"example.com"}}
	chain := merkleTreeChain(t, csr, "")
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	standalone := propertiesPEM(0, 4, 0, 0, 0, 0) + string(pemChain(chain[0]))
	landmark := propertiesPEM(0, 5, 0, 0, 0, 1, 1) + string(pemChain(withSignature(t, chain[0], "landmark")))
	// Same names and key, but from another CA.
	foreign := propertiesPEM(0, 0) + string(pemChain(merkleTreeChain(t, csr, "other-issuer")[0]))
	now := time.Now()

	for _, tc := range []struct {
		name        string
		respond     func(w http.ResponseWriter)
		wantList    string
		wantPending bool
		wantReady   bool // before the time the CA asked for
		wantErr     string
	}{
		{"available", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
			_, _ = io.WriteString(w, landmark)
		}, landmark + standalone, false, false, ""},
		{"pending", func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusAccepted)
		}, standalone, true, false, ""},
		{"pending without a time", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusAccepted)
		}, standalone, true, true, ""},
		{"error", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusNotFound)
		}, standalone, true, true, "HTTP 404"},
		{"different certificate", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
			_, _ = io.WriteString(w, foreign)
		}, standalone, true, true, "different certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Replay-Nonce", "nonce-value")
				switch r.URL.Path {
				case "/directory":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newOrder": srv.URL + "/new-order"})
				case "/nonce":
				case "/landmark":
					tc.respond(w)
				default:
					t.Errorf("unexpected request to %s", r.URL.Path)
				}
			}))
			defer srv.Close()

			store := storage.New(t.TempDir())
			accountKey, err := storage.GenerateAccountKey()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SaveAccountMeta("account", storage.AccountMeta{URL: srv.URL + "/acct/1", Directory: srv.URL + "/directory"}); err != nil {
				t.Fatal(err)
			}
			if err := storage.WriteKey(store.AccountKeyPath("account"), accountKey); err != nil {
				t.Fatal(err)
			}
			if err := store.SaveCertMeta("example.com", storage.CertMeta{
				Account: "account", Directory: srv.URL + "/directory", Names: csr.DNSNames, SerialNumber: leaf.SerialNumber.String(),
				OptionalAlternates: []storage.CertOptionalAlternate{{URL: srv.URL + "/landmark"}},
			}); err != nil {
				t.Fatal(err)
			}
			paths := store.CertPaths("example.com")
			if err := storage.WriteKey(paths.Key, key); err != nil {
				t.Fatal(err)
			}
			if err := storage.WriteSingleCertDER(paths.Cert, chain[0], 0o644); err != nil {
				t.Fatal(err)
			}
			if err := storage.WriteFileAtomic(paths.CredentialList, []byte(standalone), 0o644); err != nil {
				t.Fatal(err)
			}
			if !OptionalAlternatesReady(store, "example.com", now) {
				t.Fatal("new alternate is not ready to be requested")
			}

			err = FetchOptionalAlternates(context.Background(), store, "example.com", srv.Client(), now, io.Discard)
			if (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("FetchOptionalAlternates error = %v, want %q", err, tc.wantErr)
			}
			if got, err := os.ReadFile(paths.CredentialList); err != nil || string(got) != tc.wantList {
				t.Fatalf("credential list = %q, %v; want %q", got, err, tc.wantList)
			}
			if got := OptionalAlternatesReady(store, "example.com", now); got != tc.wantReady {
				t.Fatalf("ready again at once = %t, want %t", got, tc.wantReady)
			}
			if got := OptionalAlternatesReady(store, "example.com", now.Add(2*time.Hour)); got != tc.wantPending {
				t.Fatalf("ready later = %t, want %t", got, tc.wantPending)
			}
		})
	}
}

func TestOptionalAlternatesNotReadyForRevokedCertificate(t *testing.T) {
	store := storage.New(t.TempDir())
	now := time.Now()
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		RevokedAt:          &now,
		OptionalAlternates: []storage.CertOptionalAlternate{{URL: "https://ca.example/landmark"}},
	}); err != nil {
		t.Fatal(err)
	}
	if OptionalAlternatesReady(store, "example.com", now) {
		t.Fatal("would fetch another chain for a revoked certificate")
	}
}

func TestFetchOptionalAlternatesPreservesPreferenceOrder(t *testing.T) {
	key, err := storage.GenerateKey(config.KeySpec{Type: "mldsa44"})
	if err != nil {
		t.Fatal(err)
	}
	csr := &x509.CertificateRequest{PublicKey: key.Public(), DNSNames: []string{"example.com"}}
	chain := merkleTreeChain(t, csr, "")
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	standalone := propertiesPEM(0, 4, 0, 0, 0, 0) + string(pemChain(chain[0]))
	firstAlt := propertiesPEM(0, 5, 0, 0, 0, 1, 1) + string(pemChain(withSignature(t, chain[0], "landmark-1")))
	secondAlt := propertiesPEM(0, 5, 0, 0, 0, 1, 2) + string(pemChain(withSignature(t, chain[0], "landmark-2")))

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Replay-Nonce", "nonce-value")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newOrder": srv.URL + "/new-order"})
		case "/nonce":
		case "/alt1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
			_, _ = io.WriteString(w, firstAlt)
		case "/alt2":
			w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
			_, _ = io.WriteString(w, secondAlt)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := storage.New(t.TempDir())
	accountKey, err := storage.GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAccountMeta("account", storage.AccountMeta{URL: srv.URL + "/acct/1", Directory: srv.URL + "/directory"}); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(store.AccountKeyPath("account"), accountKey); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		Account: "account", Directory: srv.URL + "/directory", Names: csr.DNSNames, SerialNumber: leaf.SerialNumber.String(),
		OptionalAlternates: []storage.CertOptionalAlternate{
			{URL: srv.URL + "/alt1"},
			{URL: srv.URL + "/alt2"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	paths := store.CertPaths("example.com")
	if err := storage.WriteKey(paths.Key, key); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteSingleCertDER(paths.Cert, chain[0], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteFileAtomic(paths.CredentialList, []byte(standalone), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := FetchOptionalAlternates(context.Background(), store, "example.com", srv.Client(), time.Now(), io.Discard); err != nil {
		t.Fatalf("FetchOptionalAlternates: %v", err)
	}
	want := firstAlt + secondAlt + standalone
	if got, err := os.ReadFile(paths.CredentialList); err != nil || string(got) != want {
		t.Fatalf("credential list = %q, %v; want %q", got, err, want)
	}
}

// withSignature replaces the signature of a certificate, which is all that
// differs between the two forms of a Merkle Tree Certificate.
func withSignature(t *testing.T, der []byte, signature string) []byte {
	t.Helper()
	var cert []asn1.RawValue
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		t.Fatal(err)
	}
	bits, err := asn1.Marshal(asn1.BitString{Bytes: []byte(signature), BitLength: 8 * len(signature)})
	if err != nil {
		t.Fatal(err)
	}
	cert[2] = asn1.RawValue{FullBytes: bits}
	out, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
