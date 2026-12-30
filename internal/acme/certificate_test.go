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

package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// Exercise both representations in a single order. The optional chain must
// not delay delivery of either the preferred chain or an ordinary alternate.
func TestCertificatePropertiesAndAlternates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})
	properties := []byte{0, 5, 0, 99, 0, 1, 7} // one unknown property
	withProperties := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties}), chain...)
	polls := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Replay-Nonce", "nonce-value")
		if r.Method == http.MethodPost {
			if got := r.Header.Get("Accept"); got != "application/pem-certificate-chain-with-properties, application/pem-certificate-chain" {
				t.Errorf("certificate Accept = %q", got)
			}
		} else if r.Header.Get("Accept") != "" {
			t.Error("certificate Accept leaked to unrelated request")
		}
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newOrder": srv.URL + "/new-order"})
		case "/nonce":
		case "/cert":
			w.Header().Add("Link", `<`+srv.URL+`/alternate>; rel=alternate`)
			w.Header().Add("Link", `<cert/landmark>;rel="acme-optional-alternate"`)
			w.Header().Set("Content-Type", pemChainWithProperties)
			_, _ = w.Write(withProperties)
		case "/alternate":
			w.Header().Set("Content-Type", pemChain)
			_, _ = w.Write(chain)
		case "/cert/landmark":
			if polls++; polls == 1 {
				w.Header().Set("Retry-After", "600")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", pemChainWithProperties)
			_, _ = w.Write(withProperties)
		case "/no-properties":
			w.Header().Set("Content-Type", pemChainWithProperties)
			_, _ = w.Write(chain)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := &Client{Directory: srv.URL + "/directory", HTTPClient: srv.Client()}
	account := Account{PrivateKey: key, Location: srv.URL + "/account"}

	chains, err := client.GetCertificateChain(t.Context(), account, srv.URL+"/cert")
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 2 || polls != 0 {
		t.Fatalf("got %d chains and %d optional requests, want 2 and 0", len(chains), polls)
	}
	landmark := srv.URL + "/cert/landmark"
	if !bytes.Equal(chains[0].ChainPEM, chain) || !bytes.Equal(chains[0].Properties, properties) ||
		!slices.Equal(chains[0].OptionalAlternates, []string{landmark}) {
		t.Fatalf("preferred chain = %+v", chains[0])
	}
	if !bytes.Equal(chains[1].ChainPEM, chain) || chains[1].Properties != nil || chains[1].OptionalAlternates != nil {
		t.Fatalf("preferred path metadata leaked into alternate: %+v", chains[1])
	}

	before := time.Now()
	_, err = client.GetCertificateChain(t.Context(), account, landmark)
	var pending *CertificatePendingError
	if !errors.As(err, &pending) || pending.URL != landmark ||
		pending.RetryAfter.Before(before.Add(600*time.Second)) ||
		pending.RetryAfter.After(time.Now().Add(600*time.Second)) || polls != 1 {
		t.Fatalf("expected one pending response with Retry-After, got %v", err)
	}
	chains, err = client.GetCertificateChain(t.Context(), account, landmark)
	if err != nil || len(chains) != 1 || !bytes.Equal(chains[0].ChainPEM, chain) || !bytes.Equal(chains[0].Properties, properties) {
		t.Fatalf("fetching available alternate: %+v, %v", chains, err)
	}

	if _, err := client.GetCertificateChain(t.Context(), account, srv.URL+"/no-properties"); err == nil {
		t.Fatal("accepted a properties response without properties")
	}
}

func TestGetSingleCertificateChainSkipsARIAndAlternates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(42),
		Subject:        pkix.Name{CommonName: "example.com"},
		AuthorityKeyId: []byte{1, 2, 3, 4},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	properties := []byte{0, 5, 0, 0, 0, 1, 1}
	withProperties := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties}), chain...)

	var ariHits, altHits int
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Replay-Nonce", "nonce-value")
		switch {
		case r.URL.Path == "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":    srv.URL + "/nonce",
				"newOrder":    srv.URL + "/new-order",
				"renewalInfo": srv.URL + "/ari",
			})
		case r.URL.Path == "/nonce":
		case r.URL.Path == "/cert/landmark":
			w.Header().Add("Link", `<`+srv.URL+`/alternate>; title="standalone"; rel="alternate"`)
			w.Header().Set("Content-Type", pemChainWithProperties)
			_, _ = w.Write(withProperties)
		case r.URL.Path == "/alternate":
			altHits++
			w.Header().Set("Content-Type", pemChain)
			_, _ = w.Write(chain)
		case len(r.URL.Path) >= 4 && r.URL.Path[:4] == "/ari":
			ariHits++
			w.WriteHeader(http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := &Client{Directory: srv.URL + "/directory", HTTPClient: srv.Client()}
	account := Account{PrivateKey: key, Location: srv.URL + "/account"}
	cert, err := client.GetSingleCertificateChain(t.Context(), account, srv.URL+"/cert/landmark")
	if err != nil {
		t.Fatalf("GetSingleCertificateChain: %v", err)
	}
	if !bytes.Equal(cert.ChainPEM, chain) || !bytes.Equal(cert.Properties, properties) {
		t.Fatalf("unexpected single chain: %+v", cert)
	}
	if ariHits != 0 || altHits != 0 {
		t.Fatalf("GetSingleCertificateChain made %d ARI and %d alternate requests, want 0 and 0", ariHits, altHits)
	}
}

func TestExtractLinksRFC8288(t *testing.T) {
	resp := &http.Response{Header: make(http.Header)}
	resp.Header.Add("Link", `<https://ca.example/a>; title="first, second; third"; rel="acme-optional-alternate", <https://ca.example/b>; foo; REL = "alternate acme-optional-alternate"`)
	resp.Header.Add("Link", `<https://ca.example/c>; rel=ACME-OPTIONAL-ALTERNATE`)
	resp.Header.Add("Link", `malformed, <https://ca.example/d>; title="x\"y"; rel="up"`)

	got := extractLinks(resp, "acme-optional-alternate")
	want := []string{"https://ca.example/a", "https://ca.example/b", "https://ca.example/c"}
	if !slices.Equal(got, want) {
		t.Fatalf("extractLinks(acme-optional-alternate) = %v, want %v", got, want)
	}
	if gotUp := extractLinks(resp, "up"); !slices.Equal(gotUp, []string{"https://ca.example/d"}) {
		t.Fatalf("extractLinks(up) = %v, want [https://ca.example/d]", gotUp)
	}
}
