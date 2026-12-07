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

package ech

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestGenerateAndPEMRoundTrip(t *testing.T) {
	for _, kem := range []string{"x25519", "p256", "p384"} {
		t.Run(kem, func(t *testing.T) {
			kp, err := Generate(GenerateParams{
				PublicName:     "public.example.com",
				MaxNameLength:  64,
				KEM:            kem,
				AvoidConfigIDs: []uint8{1, 2, 3},
			})
			if err != nil {
				t.Fatalf("Generate(%s): %v", kem, err)
			}
			if kp.ConfigID == 1 || kp.ConfigID == 2 || kp.ConfigID == 3 {
				t.Fatalf("config_id %d collided with avoided set", kp.ConfigID)
			}

			pemBytes, err := MarshalPEM(kp)
			if err != nil {
				t.Fatalf("MarshalPEM: %v", err)
			}
			parsed, err := ParsePEM(pemBytes)
			if err != nil {
				t.Fatalf("ParsePEM: %v", err)
			}
			if parsed.ConfigID != kp.ConfigID || parsed.KEM != kp.KEM || parsed.PublicName != kp.PublicName {
				t.Fatalf("parsed metadata mismatch: got %+v, want %+v", parsed, kp)
			}
			if !bytes.Equal(parsed.Config, kp.Config) {
				t.Fatalf("parsed Config bytes differ")
			}
			if !bytes.Equal(parsed.PrivateKey, kp.PrivateKey) {
				t.Fatalf("parsed PrivateKey bytes differ")
			}

			list, err := kp.ConfigList()
			if err != nil {
				t.Fatalf("ConfigList: %v", err)
			}
			cfgPEM, err := MarshalConfigPEM(list)
			if err != nil {
				t.Fatalf("MarshalConfigPEM: %v", err)
			}
			if !bytes.Contains(cfgPEM, []byte("BEGIN ECHCONFIG")) {
				t.Fatalf("unexpected config PEM:\n%s", cfgPEM)
			}
		})
	}
}

func TestGeneratePostQuantumKEMsJSON(t *testing.T) {
	for _, kem := range []string{"mlkem768-x25519", "mlkem768-p256", "mlkem1024-p384", "mlkem768", "mlkem1024"} {
		t.Run(kem, func(t *testing.T) {
			kp, err := Generate(GenerateParams{
				PublicName: "public.example.com",
				KEM:        kem,
			})
			if err != nil {
				t.Fatalf("Generate %s: %v", kem, err)
			}
			if _, err := MarshalPEM(kp); err == nil {
				t.Fatalf("expected MarshalPEM to reject %s", kem)
			}
			gotName, err := KEMNameByID(kp.KEMID)
			if err != nil || gotName != kem {
				t.Fatalf("KEMNameByID(0x%04x) = (%q, %v), want %q", kp.KEMID, gotName, err, kem)
			}
			cfg, err := ParseConfig(kp.Config)
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if len(cfg.CipherSuites) != 3 || FormatCipherSuite(cfg.CipherSuites[0]) != "hkdf-sha256/aes-256-gcm" {
				t.Fatalf("default cipher suites = %+v, want aes-256-gcm first", cfg.CipherSuites)
			}
			rawJSON, err := MarshalJSONBundle(kp)
			if err != nil {
				t.Fatalf("MarshalJSONBundle: %v", err)
			}
			var entries []JSONKeyEntry
			if err := json.Unmarshal(rawJSON, &entries); err != nil {
				t.Fatalf("unmarshal JSON: %v", err)
			}
			if len(entries) != 1 || !entries[0].SendAsRetry || entries[0].KEM != kem {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

// TestTLS13ECHHandshakeAndRotation verifies our generated ECH keys, RFC 9934
// PEMs, and active/retiring/retry_configs flow end to end against Go's stdlib
// crypto/tls ECH implementation.
func TestTLS13ECHHandshakeAndRotation(t *testing.T) {
	caCert, caKey := testSelfSignedCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	publicCert := testSignLeaf(t, caCert, caKey, "public.example.com")
	innerCert := testSignLeaf(t, caCert, caKey, "secret.example.com")

	kExpired, err := Generate(GenerateParams{PublicName: "public.example.com", KEM: "x25519"})
	if err != nil {
		t.Fatal(err)
	}
	kRetiring, err := Generate(GenerateParams{
		PublicName:     "public.example.com",
		KEM:            "x25519",
		AvoidConfigIDs: []uint8{kExpired.ConfigID},
	})
	if err != nil {
		t.Fatal(err)
	}
	kActive, err := Generate(GenerateParams{
		PublicName:     "public.example.com",
		KEM:            "x25519",
		AvoidConfigIDs: []uint8{kExpired.ConfigID, kRetiring.ConfigID},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Round-trip active and retiring keys through RFC 9934 PEM to prove PEM
	// deployment material works directly in a real TLS 1.3 ECH server.
	activePEM, err := MarshalPEM(kActive)
	if err != nil {
		t.Fatal(err)
	}
	retiringPEM, err := MarshalPEM(kRetiring)
	if err != nil {
		t.Fatal(err)
	}
	activeLoaded, err := ParsePEM(activePEM)
	if err != nil {
		t.Fatal(err)
	}
	retiringLoaded, err := ParsePEM(retiringPEM)
	if err != nil {
		t.Fatal(err)
	}

	serverCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == "secret.example.com" {
				return &innerCert, nil
			}
			return &publicCert, nil
		},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{Config: activeLoaded.Config, PrivateKey: activeLoaded.PrivateKey, SendAsRetry: true},
			{Config: retiringLoaded.Config, PrivateKey: retiringLoaded.PrivateKey, SendAsRetry: false},
		},
	}

	dial := func(echList []byte) (tls.ConnectionState, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvErr := make(chan error, 1)
		go func() {
			sConn, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer sConn.Close()
			ts := tls.Server(sConn, serverCfg)
			err = ts.Handshake()
			if err == nil {
				_, _ = ts.Write([]byte("ok"))
			}
			_ = ts.Close()
			srvErr <- err
		}()

		cConn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cConn.Close()
		tc := tls.Client(cConn, &tls.Config{
			MinVersion:                     tls.VersionTLS13,
			ServerName:                     "secret.example.com",
			RootCAs:                        pool,
			EncryptedClientHelloConfigList: echList,
		})
		err = tc.Handshake()
		state := tc.ConnectionState()
		if err == nil {
			var buf [2]byte
			_, _ = tc.Read(buf[:])
		}
		_ = tc.Close()
		<-srvErr
		return state, err
	}

	// 1. Active key succeeds with ECH accepted and inner certificate presented.
	activeList, _ := kActive.ConfigList()
	st, err := dial(activeList)
	if err != nil {
		t.Fatalf("active ECH handshake failed: %v", err)
	}
	if !st.ECHAccepted || st.PeerCertificates[0].DNSNames[0] != "secret.example.com" {
		t.Fatalf("active ECH state: accepted=%v cert=%v", st.ECHAccepted, st.PeerCertificates[0].DNSNames)
	}

	// 2. Retiring key still decrypts seamlessly during grace period.
	retiringList, _ := kRetiring.ConfigList()
	st, err = dial(retiringList)
	if err != nil {
		t.Fatalf("retiring ECH handshake failed: %v", err)
	}
	if !st.ECHAccepted || st.PeerCertificates[0].DNSNames[0] != "secret.example.com" {
		t.Fatalf("retiring ECH state: accepted=%v cert=%v", st.ECHAccepted, st.PeerCertificates[0].DNSNames)
	}

	// 3. Expired key fails decryption, returns retry_configs containing ONLY
	// the active key, and retrying with retry_configs succeeds.
	expiredList, _ := kExpired.ConfigList()
	_, err = dial(expiredList)
	var rej *tls.ECHRejectionError
	if !errors.As(err, &rej) {
		t.Fatalf("expired key error = %v, want ECHRejectionError", err)
	}
	if !bytes.Equal(rej.RetryConfigList, activeList) {
		t.Fatalf("retry_configs = %s, want active %s",
			base64.StdEncoding.EncodeToString(rej.RetryConfigList),
			base64.StdEncoding.EncodeToString(activeList))
	}
	st, err = dial(rej.RetryConfigList)
	if err != nil || !st.ECHAccepted {
		t.Fatalf("retry handshake failed: accepted=%v err=%v", st.ECHAccepted, err)
	}
}

func testSelfSignedCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func testSignLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, ca.Raw},
		PrivateKey:  key,
	}
}
