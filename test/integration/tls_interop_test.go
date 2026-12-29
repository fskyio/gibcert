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

//go:build integration

package integration

import (
	"bytes"
	"crypto/ecdh"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startOpenSSLServer serves the certificate with `openssl s_server`.
func startOpenSSLServer(t *testing.T, cert, chain, key string) string {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	args := []string{"s_server", "-accept", addr, "-cert", cert, "-key", key, "-www"}
	if chain != "" {
		args = append(args, "-cert_chain", chain)
	}
	startDaemon(t, "openssl s_server", requireBin(t, "openssl"), nil, args...)
	waitUntil(t, 10*time.Second, "openssl s_server", func() error {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err != nil {
			return err
		}
		return conn.Close()
	})
	return addr
}

func mustOpenSSL(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runCmd(t, requireBin(t, "openssl"), nil, "", args...)
	if err != nil {
		t.Fatalf("openssl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// daneVerify connects with OpenSSL's DANE client, trusting only the given
// TLSA records.
func daneVerify(t *testing.T, addr, name string, records []string) (string, error) {
	t.Helper()
	args := []string{"s_client", "-connect", addr, "-dane_tlsa_domain", name, "-verify_return_error", "-brief"}
	for _, rec := range records {
		args = append(args, "-dane_tlsa_rrdata", rec)
	}
	return runCmd(t, requireBin(t, "openssl"), nil, "", args...)
}

func TestDANEPublishedRecordsVerifyWithOpenSSL(t *testing.T) {
	for _, mtype := range []string{"1", "2"} {
		t.Run("matching-type-"+mtype, func(t *testing.T) {
			knot := startKnot(t)
			work := t.TempDir()
			certPath := filepath.Join(work, "cert.pem")
			chainPath := filepath.Join(work, "chain.pem")
			keyPath := filepath.Join(work, "key.pem")
			cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), fmt.Sprintf(`
ca local-ca {
	type local
}

provider knot {
	type dns
	driver rfc2136
	command %q
	server %s
	zone example.test
	secret tsig-key {
		file %q
	}
}

certificate mail {
	ca local-ca
	names mail.example.test

	tlsa {
		provider knot
		port 25
		type 3 1 %s
		ttl 1
	}

	deploy local {
		cert %q
		chain %q
		key %q
		mode 0600
	}
}
`, requireBin(t, "nsupdate"), knot.ServerField, knot.BINDKeyFile, mtype, certPath, chainPath, keyPath))
			gibcert := func(args ...string) {
				t.Helper()
				mustGibcert(t, nil, append([]string{"--config", cfgPath, "--state-dir", filepath.Join(work, "state")}, args...)...)
			}
			// records returns the TLSA RRset in s_client's rrdata form.
			records := func() []string {
				t.Helper()
				lines, err := digShort(t, knot.Host, knot.Port, "_25._tcp.mail.example.test", "TLSA")
				if err != nil {
					t.Fatal(err)
				}
				for i, line := range lines {
					f := strings.Fields(line)
					if len(f) < 4 || f[2] != mtype {
						t.Fatalf("unexpected TLSA record %q", line)
					}
					lines[i] = strings.Join(f[:3], " ") + " " + strings.Join(f[3:], "")
				}
				return lines
			}
			verifyServed := func(rrset []string) {
				t.Helper()
				addr := startOpenSSLServer(t, certPath, chainPath, keyPath)
				out, err := daneVerify(t, addr, "mail.example.test", rrset)
				if err != nil || !strings.Contains(out, "Verification: OK") {
					t.Fatalf("DANE verification against %v failed: %v\n%s", rrset, err, out)
				}
			}

			publicKey := func() string {
				t.Helper()
				return mustOpenSSL(t, "x509", "-in", certPath, "-pubkey", "-noout")
			}

			gibcert("apply", "--yes")
			before := records()
			verifyServed(before)

			// A certificate with an unrelated key must not satisfy the records.
			otherCert := filepath.Join(work, "other-cert.pem")
			otherKey := filepath.Join(work, "other-key.pem")
			mustOpenSSL(t, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
				"-days", "1", "-subj", "/CN=mail.example.test", "-keyout", otherKey, "-out", otherCert)
			if out, err := daneVerify(t, startOpenSSLServer(t, otherCert, "", otherKey), "mail.example.test", before); err == nil {
				t.Fatalf("DANE verification accepted an unrelated key:\n%s", out)
			}

			// Roll the key once the TTL has passed. A client still holding the
			// previous RRset in its cache must accept the new certificate.
			oldKey := publicKey()
			time.Sleep(1200 * time.Millisecond)
			gibcert("issue", "mail")
			gibcert("deploy", "mail")
			if publicKey() == oldKey {
				t.Fatal("issue and deploy did not roll the certificate key")
			}
			verifyServed(before)
			verifyServed(records())

			// Records lost on the server are republished by reconcile.
			nsupdate := exec.Command(requireBin(t, "nsupdate"), "-k", knot.BINDKeyFile)
			nsupdate.Stdin = strings.NewReader(fmt.Sprintf("server %s\nzone example.test\nupdate delete _25._tcp.mail.example.test TLSA\nsend\n", knot.ServerField))
			if out, err := nsupdate.CombinedOutput(); err != nil {
				t.Fatalf("delete TLSA records: %v\n%s", err, out)
			}
			if got := records(); len(got) != 0 {
				t.Fatalf("TLSA records still present after delete: %v", got)
			}
			gibcert("tlsa", "reconcile", "mail")
			verifyServed(records())
		})
	}
}

// loadECHServerKey converts a deployed RFC 9934 ECH PEM file into the form
// crypto/tls serves. It expects a single-entry ECHConfigList.
func loadECHServerKey(t *testing.T, path string, sendAsRetry bool) tls.EncryptedClientHelloKey {
	t.Helper()
	key := tls.EncryptedClientHelloKey{SendAsRetry: sendAsRetry}
	for rest := readFile(t, path); ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "PRIVATE KEY":
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				t.Fatalf("parse ECH private key in %s: %v", path, err)
			}
			priv, ok := parsed.(*ecdh.PrivateKey)
			if !ok {
				t.Fatalf("ECH private key in %s is %T", path, parsed)
			}
			key.PrivateKey = priv.Bytes()
		case "ECHCONFIG":
			// uint16 list length, then version, uint16 length, contents.
			list := block.Bytes
			if len(list) < 6 || len(list) != 6+int(binary.BigEndian.Uint16(list[4:6])) {
				t.Fatalf("%s: want exactly one ECHConfig, got %x", path, list)
			}
			key.Config = list[2:]
		}
	}
	if key.PrivateKey == nil || key.Config == nil {
		t.Fatalf("%s: missing private key or ECHCONFIG block", path)
	}
	return key
}

// echHandshake runs one TLS handshake over loopback and returns the client's
// view of it.
func echHandshake(t *testing.T, cert tls.Certificate, roots *x509.CertPool, keys []tls.EncryptedClientHelloKey, configList []byte) (tls.ConnectionState, error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// The client's error is the one asserted on.
		_ = conn.(*tls.Conn).Handshake()
	}()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
		ServerName:                     "secret.example.test",
		RootCAs:                        roots,
		EncryptedClientHelloConfigList: configList,
	})
	var state tls.ConnectionState
	if err == nil {
		state = conn.ConnectionState()
		_ = conn.Close()
	}
	_ = ln.Close()
	<-done
	return state, err
}

func TestECHPublishedConfigCompletesTLSHandshake(t *testing.T) {
	knot := startKnot(t)
	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	fullchain := filepath.Join(work, "fullchain.pem")
	keyPath := filepath.Join(work, "key.pem")
	current := filepath.Join(work, "current.ech")
	previous := filepath.Join(work, "previous.ech")
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), fmt.Sprintf(`
ca local-ca {
	type local
}

certificate site {
	ca local-ca
	names secret.example.test example.test

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}

provider knot {
	type dns
	driver rfc2136
	command %q
	server %s
	zone example.test
	secret tsig-key {
		file %q
	}
}

ech edge {
	public-name example.test

	rotate {
		every 30d
		grace-period 5m
	}

	deploy server {
		current %q
		previous %q
		mode 0600
	}

	dns public {
		provider knot
		mode replace
		names secret.example.test
		ttl 60
	}
}
`, fullchain, keyPath, requireBin(t, "nsupdate"), knot.ServerField, knot.BINDKeyFile, current, previous))

	// publishedConfig is what a client learns from the HTTPS record.
	publishedConfig := func() []byte {
		t.Helper()
		recs, err := digShort(t, knot.Host, knot.Port, "secret.example.test", "HTTPS")
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range strings.Fields(strings.Join(recs, " ")) {
			if value, ok := strings.CutPrefix(field, "ech="); ok {
				list, err := base64.StdEncoding.DecodeString(strings.Trim(value, `"`))
				if err != nil {
					t.Fatalf("decode ech= from %v: %v", recs, err)
				}
				return list
			}
		}
		t.Fatalf("no ech= parameter in HTTPS records %v", recs)
		return nil
	}

	mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")

	cert, err := tls.LoadX509KeyPair(fullchain, keyPath)
	if err != nil {
		t.Fatalf("load deployed certificate: %v", err)
	}
	roots := x509.NewCertPool()
	exported := mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "ca", "export", "local-ca")
	if !roots.AppendCertsFromPEM([]byte(exported)) {
		t.Fatalf("parse exported CA:\n%s", exported)
	}
	accepted := func(keys []tls.EncryptedClientHelloKey, list []byte) {
		t.Helper()
		state, err := echHandshake(t, cert, roots, keys, list)
		if err != nil {
			t.Fatalf("handshake: %v", err)
		}
		if !state.ECHAccepted {
			t.Fatal("server did not accept ECH")
		}
	}

	oldList := publishedConfig()
	accepted([]tls.EncryptedClientHelloKey{loadECHServerKey(t, current, true)}, oldList)

	mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "ech", "rotate", "--force", "edge")
	newList := publishedConfig()
	if bytes.Equal(oldList, newList) {
		t.Fatal("published ECH config did not change after rotation")
	}

	// A server loading current and previous serves both cached and fresh clients.
	both := []tls.EncryptedClientHelloKey{
		loadECHServerKey(t, current, true),
		loadECHServerKey(t, previous, false),
	}
	accepted(both, oldList)
	accepted(both, newList)

	// Once the previous key is dropped, a stale client is rejected and handed
	// the published config to retry with.
	_, err = echHandshake(t, cert, roots, both[:1], oldList)
	var rejection *tls.ECHRejectionError
	if !errors.As(err, &rejection) {
		t.Fatalf("stale ECH config: error = %v, want ECHRejectionError", err)
	}
	if !bytes.Equal(rejection.RetryConfigList, newList) {
		t.Fatalf("retry config = %x, want published %x", rejection.RetryConfigList, newList)
	}
}

func TestLocalCAOutputsLoadInOpenSSL(t *testing.T) {
	algorithms := mustOpenSSL(t, "list", "-signature-algorithms")
	for _, tc := range []struct {
		name, key string
	}{
		{"ecdsa-p256", "type ecdsa\n\t\tcurve p256"},
		{"ecdsa-p384", "type ecdsa\n\t\tcurve p384"},
		{"rsa-2048", "type rsa\n\t\tbits 2048"},
		{"mldsa44", "type mldsa44"},
		{"mldsa65", "type mldsa65"},
		{"mldsa87", "type mldsa87"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.HasPrefix(tc.name, "mldsa") && !strings.Contains(strings.ToUpper(algorithms), "ML-DSA") {
				t.Skip("this OpenSSL has no ML-DSA support (needs 3.5+)")
			}
			work := t.TempDir()
			path := func(name string) string { return filepath.Join(work, name) }
			cfgPath := writeFile(t, path("gibcert.scfg"), fmt.Sprintf(`
ca local-ca {
	type local
	key {
		%[1]s
	}
}

certificate app {
	ca local-ca
	names app.example.test
	key {
		%[1]s
	}

	deploy local {
		cert %[2]q
		chain %[3]q
		key %[4]q
		cert-der %[5]q
		key-der %[6]q
		mode 0600
	}
}
`, tc.key, path("cert.pem"), path("chain.pem"), path("key.pem"), path("cert.der"), path("key.der")))
			args := []string{"--config", cfgPath, "--state-dir", path("state")}
			mustGibcert(t, nil, append(args, "apply", "--yes")...)
			ca := writeFile(t, path("ca.pem"), mustGibcert(t, nil, append(args, "ca", "export", "local-ca")...))

			mustOpenSSL(t, "verify", "-x509_strict", "-CAfile", ca, "-untrusted", path("chain.pem"),
				"-verify_hostname", "app.example.test", "-purpose", "sslserver", path("cert.pem"))

			want := mustOpenSSL(t, "x509", "-in", path("cert.pem"), "-pubkey", "-noout")
			for _, got := range []struct{ file, pub string }{
				{"key.pem", mustOpenSSL(t, "pkey", "-in", path("key.pem"), "-pubout")},
				{"key.der", mustOpenSSL(t, "pkey", "-inform", "DER", "-in", path("key.der"), "-pubout")},
				{"cert.der", mustOpenSSL(t, "x509", "-inform", "DER", "-in", path("cert.der"), "-pubkey", "-noout")},
			} {
				if got.pub != want {
					t.Fatalf("%s public key differs from cert.pem:\n%s\nwant:\n%s", got.file, got.pub, want)
				}
			}

			addr := startOpenSSLServer(t, path("cert.pem"), path("chain.pem"), path("key.pem"))
			mustOpenSSL(t, "s_client", "-connect", addr, "-CAfile", ca,
				"-verify_hostname", "app.example.test", "-verify_return_error", "-brief")
		})
	}
}
