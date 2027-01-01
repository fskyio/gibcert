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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/acme"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/renew"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// crossSignedChains returns a certificate with its key, and two chains for it. Its intermediate is
// signed by Root A in the first one and by Root B in the second one.
func crossSignedChains(t *testing.T) (stored storage.Material, viaA, viaB []byte) {
	t.Helper()
	intermediateKey, err := storage.GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := storage.GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	intermediate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	var intermediates [2][]byte
	for i, name := range []string{"Root A", "Root B"} {
		root := testCertDER(t, name, nil, nil)
		if intermediates[i], err = x509.CreateCertificate(rand.Reader, intermediate, root.cert, intermediateKey.Public(), root.key); err != nil {
			t.Fatal(err)
		}
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3), DNSNames: []string{"example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, intermediate, leafKey.Public(), intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := storage.EncodeKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return storage.Material{Cert: pemChain(leaf), Key: keyPEM}, pemChain(leaf, intermediates[0]), pemChain(leaf, intermediates[1])
}

func TestReselectChain(t *testing.T) {
	stored, viaA, viaB := crossSignedChains(t)
	_, foreign, _ := crossSignedChains(t)
	served := map[string][]byte{"/cert": viaA, "/cert/alternate": viaB}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Replay-Nonce", "nonce-value")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newOrder": srv.URL + "/new-order"})
		case "/nonce":
		case "/cert", "/cert/alternate":
			chain, ok := served[r.URL.Path]
			if !ok {
				acmeProblem(w, http.StatusNotFound, "malformed")
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			if r.URL.Path == "/cert" {
				w.Header().Set("Link", "<"+srv.URL+`/cert/alternate>; rel="alternate"`)
			}
			_, _ = w.Write(chain)
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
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
	chain, err := pemChainToDER(viaA)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := stored.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	profile := "short"
	meta := storage.CertMeta{
		Name: "example.com", Account: "account", Directory: srv.URL + "/directory", Names: []string{"example.com"},
		SerialNumber: leaf.SerialNumber.String(), Profile: &profile, IssuedAt: time.Now().UTC(),
		TLSA: &storage.CertTLSAMeta{TTL: 60}, ARI: &storage.CertARI{Serial: leaf.SerialNumber.String()},
	}
	if _, err := store.CommitCert("example.com", newGeneration(meta, srv.URL+"/cert", acme.Certificate{URL: srv.URL + "/cert"}, chain, leaf, stored.Key), time.Now()); err != nil {
		t.Fatal(err)
	}
	dir := store.CertDir("example.com")

	cert := &config.Certificate{Name: "example.com", Names: []string{"example.com"}}
	for _, step := range []struct {
		name      string
		preferred string
		served    map[string][]byte
		want      []byte
		wantErr   string
	}{
		{name: "alternate", preferred: "Root B", want: viaB},
		{name: "back to the default", want: viaA},
		{name: "not offered", preferred: "Root C", want: viaA, wantErr: "no offered chain matched"},
		{name: "certificate gone", preferred: "Root B", served: map[string][]byte{}, want: viaA, wantErr: "gibcert issue example.com"},
		{name: "another certificate", preferred: "Root A", served: map[string][]byte{"/cert": foreign}, want: viaA, wantErr: "public key does not match"},
	} {
		t.Run(step.name, func(t *testing.T) {
			if step.served != nil {
				served = step.served
			}
			cert.PreferredChain = step.preferred
			before := snapshotIssueState(t, dir)
			err := ReselectChain(context.Background(), store, cert, srv.Client(), io.Discard)
			if (err == nil) != (step.wantErr == "") || (err != nil && !strings.Contains(err.Error(), step.wantErr)) {
				t.Fatalf("ReselectChain got %v, want %q", err, step.wantErr)
			}
			if step.wantErr != "" && !reflect.DeepEqual(before, snapshotIssueState(t, dir)) {
				t.Fatal("a failed selection changed stored files")
			}
			got, err := store.ReadCertMaterial("example.com")
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Fullchain) != string(step.want) || string(got.Cert)+string(got.Chain) != string(step.want) || !strings.HasSuffix(string(got.CredentialList), string(step.want)) {
				t.Fatalf("stored chain got %q, want %q", got.Fullchain, step.want)
			}
			if string(got.Key) != string(stored.Key) {
				t.Fatal("the key changed")
			}
			if step.wantErr == "" {
				if reason := renew.ChainReconcileReason(cert, store); reason != "" {
					t.Fatalf("selection is not settled: %s", reason)
				}
			}
			// Everything that does not depend on the chain is kept.
			gotMeta, err := store.LoadCertMeta("example.com")
			if err != nil {
				t.Fatal(err)
			}
			gotMeta.CertificateURL, gotMeta.ChainURL = "", ""
			if !reflect.DeepEqual(*gotMeta, meta) {
				t.Fatalf("metadata got %+v, want %+v", *gotMeta, meta)
			}
		})
	}
}
