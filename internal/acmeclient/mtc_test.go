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
	"encoding/asn1"
	"io"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// CAs differ in whether they send the Merkle Tree CA certificate along.
func TestIssueStoresMerkleTreeCertificates(t *testing.T) {
	for _, tc := range []struct {
		name   string
		withCA bool
	}{
		{"leaf only", false},
		{"leaf and CA", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, cert := seedIssueState(t, "reused")
			cert.Key = config.KeySpec{Type: "mldsa44"}
			var response []byte
			client, _ := fakeIssueClient(t, nil, func(csr *x509.CertificateRequest) []byte {
				chain := merkleTreeChain(t, csr, "")
				if !tc.withCA {
					chain = chain[:1]
				}
				response = pemChain(chain...)
				return response
			})
			if err := Issue(context.Background(), client, cert, store, &config.Config{}, IssueOptions{Out: io.Discard}); err != nil {
				t.Fatalf("Issue: %v", err)
			}
			paths := store.CertPaths(cert.Name)
			fullchain, err := os.ReadFile(paths.Fullchain)
			if err != nil || string(fullchain) != string(response) {
				t.Fatalf("stored fullchain differs from the response: %v", err)
			}
			if _, err := os.Stat(paths.Chain); os.IsNotExist(err) == tc.withCA {
				t.Fatalf("chain file does not match the response: %v", err)
			}
		})
	}
}

func TestValidateIssuedChainRejectsMerkleTreeMismatch(t *testing.T) {
	key, err := storage.GenerateKey(config.KeySpec{Type: "mldsa44"})
	if err != nil {
		t.Fatal(err)
	}
	csr := &x509.CertificateRequest{PublicKey: key.Public(), DNSNames: []string{"example.com"}}
	for _, tc := range []struct {
		defect  string
		wantErr string
	}{
		{"other-ca", "issuer name does not match"},
		{"classical-ca", "issuer is not a Merkle Tree CA"},
		{"non-critical-ca-extension", "issuer is not a Merkle Tree CA"},
		{"not-a-ca", "issuer is not a Merkle Tree CA"},
		// A Merkle Tree CA key must not sign certificates directly.
		{"classical-leaf", "certificate 2 has unhandled critical extensions"},
		{"ca-critical-extension", "certificate 2 has unhandled critical extensions"},
		{"leaf-ca-extension", "certificate 1 has unhandled critical extensions"},
	} {
		t.Run(tc.defect, func(t *testing.T) {
			_, err := validateIssuedChain(merkleTreeChain(t, csr, tc.defect), key, csr.DNSNames, time.Now())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validateIssuedChain error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// merkleTreeChain returns a Merkle Tree Certificate for csr and the certificate
// of its CA. The inclusion proof is a placeholder.
func merkleTreeChain(t *testing.T, csr *x509.CertificateRequest, defect string) [][]byte {
	t.Helper()
	caKey, err := storage.GenerateKey(config.KeySpec{Type: "mldsa44"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	marker := pkix.Extension{Id: oidMTCCertificationAuthority, Critical: true, Value: []byte{5, 0}}
	unknown := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Merkle Tree test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		ExtraExtensions: []pkix.Extension{marker},
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1<<48 | 1),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if defect == "leaf-ca-extension" {
		leaf.ExtraExtensions = []pkix.Extension{marker}
	}
	if defect == "other-issuer" {
		ca.Subject.CommonName = "Other Merkle Tree test CA"
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if defect != "classical-leaf" {
		leafDER = withMTCProofAlgorithm(t, leafDER)
	}
	switch defect {
	case "other-ca":
		ca.Subject.CommonName = "Other Merkle Tree test CA"
	case "classical-ca":
		ca.ExtraExtensions = nil
	case "non-critical-ca-extension":
		nonCritical := marker
		nonCritical.Critical = false
		ca.ExtraExtensions = []pkix.Extension{nonCritical}
	case "not-a-ca":
		ca.IsCA = false
	case "ca-critical-extension":
		ca.ExtraExtensions = append(ca.ExtraExtensions, unknown)
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{leafDER, caDER}
}

// withMTCProofAlgorithm replaces both signature algorithms of a certificate,
// since x509.CreateCertificate cannot produce id-alg-mtcProof.
func withMTCProofAlgorithm(t *testing.T, der []byte) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		out, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	var cert, tbs []asn1.RawValue
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(cert[0].FullBytes, &tbs); err != nil {
		t.Fatal(err)
	}
	algorithm := asn1.RawValue{FullBytes: marshal(pkix.AlgorithmIdentifier{Algorithm: oidMTCProof})}
	tbs[2] = algorithm // after version and serialNumber
	cert[0] = asn1.RawValue{FullBytes: marshal(tbs)}
	cert[1] = algorithm
	return marshal(cert)
}
