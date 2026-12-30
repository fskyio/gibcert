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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/importer"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func makeTestLeafAndKeyPEM(t *testing.T, dnsNames []string) ([]byte, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func makeECJWKBytes(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	raw, err := json.Marshal(map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   b64(pubBytes[1:33]),
		"y":   b64(pubBytes[33:]),
		"d":   b64(privBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	return k, raw
}

func TestCLIImportAutoDetectPrintConfigAndAccountShowList(t *testing.T) {
	src := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	p := &paths.Paths{
		Config: filepath.Join(t.TempDir(), "missing.scfg"),
		State:  stateDir,
	}

	// Build a realistic Certbot layout with both an account and a cert.
	_, jwk := makeECJWKBytes(t)
	acctID := "deadbeef1234567890abcdef12345678"
	acctDir := filepath.Join(src, "accounts", "acme-v02.api.letsencrypt.org", "directory", acctID)
	if err := os.MkdirAll(acctDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "private_key.json"), jwk, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acctDir, "regr.json"), []byte(`{"uri":"https://acme-v02.api.letsencrypt.org/acme/acct/321","body":{"status":"valid","contact":["mailto:ops@example.com"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	leafPEM, keyPEM := makeTestLeafAndKeyPEM(t, []string{"app.example", "www.app.example"})
	liveDir := filepath.Join(src, "live", "app.example")
	if err := os.MkdirAll(liveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "cert.pem"), leafPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "renewal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "renewal", "app.example.conf"), []byte("[renewalparams]\naccount = "+acctID+"\nserver = https://acme-v02.api.letsencrypt.org/directory\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dry-run + --print-config must NOT create stateDir and must emit valid scfg on stdout.
	out, errOut, code := captureCommand(t, func() int {
		return cmdImport(p, []string{"--dry-run", "--print-config", src})
	})
	if code != 0 {
		t.Fatalf("dry-run --print-config got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run created stateDir: %v", err)
	}
	if !strings.Contains(errOut, "detected client: certbot") || !strings.Contains(errOut, "dry-run: 1 account, 1 certificate planned") {
		t.Fatalf("dry-run status stderr=%q", errOut)
	}
	if _, err := config.Read(strings.NewReader(out + "\nchallenge http-01 {\n  webroot /tmp\n}\n")); err != nil {
		t.Fatalf("--print-config stdout failed config.Read: %v\nstdout:\n%s", err, out)
	}

	// Real auto-detected import via bare path `gibcert import <path>`.
	out, errOut, code = captureCommand(t, func() int {
		return cmdImport(p, []string{src})
	})
	if code != 0 || !strings.Contains(out, "detected client: certbot") || !strings.Contains(out, "imported 1 account, 1 certificate") {
		t.Fatalf("real import got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// `gibcert account show letsencrypt` works even without config.
	out, errOut, code = captureCommand(t, func() int {
		return cmdAccount(p, []string{"show", "letsencrypt"})
	})
	if code != 0 ||
		!strings.Contains(out, "account:     letsencrypt") ||
		!strings.Contains(out, "key:         ECDSA P-256") ||
		!strings.Contains(out, "thumbprint:  ") ||
		!strings.Contains(out, "https://acme-v02.api.letsencrypt.org/acme/acct/321") {
		t.Fatalf("account show got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Write a matching config and check `gibcert account list` + `gibcert account show`.
	cfgPath := filepath.Join(t.TempDir(), "gibcert.scfg")
	cfgContent := `
account letsencrypt {
  ca letsencrypt
  email ops@example.com
}
certificate app.example {
  account letsencrypt
  names app.example www.app.example
  challenge http-01 {
    webroot /tmp
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}
	p.Config = cfgPath
	out, errOut, code = captureCommand(t, func() int {
		return cmdAccount(p, []string{"list"})
	})
	if code != 0 || !strings.Contains(out, "letsencrypt") || !strings.Contains(out, "ready") || !strings.Contains(out, "ECDSA P-256") {
		t.Fatalf("account list got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestCLIImportAccountWithVerifyAgainstMockACME(t *testing.T) {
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
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/new-account":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", srv.URL+"/acct/recovered")
			_, _ = io.WriteString(w, `{"status":"valid","contact":["mailto:recovered@example.com"]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, jwk := makeECJWKBytes(t)
	keyFile := filepath.Join(t.TempDir(), "private_key.json")
	if err := os.WriteFile(keyFile, jwk, 0o600); err != nil {
		t.Fatal(err)
	}

	p := &paths.Paths{State: t.TempDir()}
	out, errOut, code := captureCommand(t, func() int {
		return cmdImport(p, []string{
			"account",
			"--name", "custom",
			"--key", keyFile,
			"--directory", srv.URL + "/directory",
			"--verify",
		})
	})
	if code != 0 || !strings.Contains(out, "verified") || !strings.Contains(out, "recovered@example.com") {
		t.Fatalf("import account --verify got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	store := storage.New(p.State)
	meta, err := store.LoadAccountMeta("custom")
	if err != nil || meta.URL != srv.URL+"/acct/recovered" || meta.Email != "recovered@example.com" {
		t.Fatalf("meta got %+v err=%v", meta, err)
	}
}

func TestCLIImportVerifyUsesConfiguredProxy(t *testing.T) {
	tests := []struct {
		name   string
		config string
		args   []string
	}{
		{
			name:   "account proxy, client import",
			config: "ca corp {\n  directory %DIR%\n}\naccount work {\n  ca corp\n  proxy %PROXY%\n}\n",
			args:   []string{"uacme", "--ca", "corp"},
		},
		{
			name:   "account proxy, key file import",
			config: "ca corp {\n  directory %DIR%\n}\naccount work {\n  ca corp\n  proxy %PROXY%\n}\n",
			args:   []string{"account", "--name", "work"},
		},
		{
			name:   "ca proxy, trailing slash in directory",
			config: "ca corp {\n  directory %DIR%/\n  proxy %PROXY%\n}\n",
			args:   []string{"uacme", "--directory", "%DIR%"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var direct, proxied atomic.Int32
			ca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				direct.Add(1)
				http.Error(w, "direct", http.StatusInternalServerError)
			}))
			defer ca.Close()
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				proxied.Add(1)
				http.Error(w, "proxied", http.StatusInternalServerError)
			}))
			defer proxy.Close()
			expand := strings.NewReplacer("%DIR%", ca.URL+"/directory", "%PROXY%", proxy.URL)

			_, jwk := makeECJWKBytes(t)
			src := t.TempDir()
			keyFile := filepath.Join(src, "private", "key.pem")
			if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyFile, jwk, 0o600); err != nil {
				t.Fatal(err)
			}
			p := &paths.Paths{Config: filepath.Join(t.TempDir(), "gibcert.scfg"), State: t.TempDir()}
			if err := os.WriteFile(p.Config, []byte(expand.Replace(tc.config)), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{tc.args[0], "--verify", "--dry-run"}
			for _, a := range tc.args[1:] {
				args = append(args, expand.Replace(a))
			}
			if tc.args[0] == "account" {
				args = append(args, "--key", keyFile)
			} else {
				args = append(args, src)
			}
			out, errOut, _ := captureCommand(t, func() int { return cmdImport(p, args) })
			if direct.Load() != 0 || proxied.Load() == 0 {
				t.Fatalf("direct=%d proxied=%d, want only proxied requests\nstdout=%q stderr=%q", direct.Load(), proxied.Load(), out, errOut)
			}
		})
	}
}

func TestCLIImportAccountInheritsConfiguredDirectory(t *testing.T) {
	_, jwk := makeECJWKBytes(t)
	keyFile := filepath.Join(t.TempDir(), "private_key.json")
	if err := os.WriteFile(keyFile, jwk, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: filepath.Join(t.TempDir(), "gibcert.scfg"), State: t.TempDir()}
	// The ca block relies on the default type.
	if err := os.WriteFile(p.Config, []byte("ca corp {\n  directory https://ca.example/acme/dir/\n}\naccount work {\n  ca corp\n  email pki@example.com\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := captureCommand(t, func() int {
		return cmdImport(p, []string{"account", "--name", "work", "--key", keyFile})
	})
	if code != 0 {
		t.Fatalf("import account got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	meta, err := storage.New(p.State).LoadAccountMeta("work")
	if err != nil || meta.Directory != "https://ca.example/acme/dir/" || meta.Email != "pki@example.com" {
		t.Fatalf("meta got %+v err=%v, want configured directory and email", meta, err)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdAccount(p, []string{"show", "work"}) })
	if code != 0 || !strings.Contains(out, "configured (ca: corp)") || !strings.Contains(out, "directory:   https://ca.example/acme/dir/\n") {
		t.Fatalf("account show got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestCLIBrokenConfigIsReported(t *testing.T) {
	_, jwk := makeECJWKBytes(t)
	src := t.TempDir()
	keyFile := filepath.Join(src, "private", "key.pem")
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, jwk, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: filepath.Join(t.TempDir(), "gibcert.scfg"), State: filepath.Join(t.TempDir(), "state")}
	if err := os.WriteFile(p.Config, []byte("include missing.scfg\naccount work {\n  ca letsencrypt\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"uacme", "--ca", "letsencrypt", src},
		{"account", "--name", "work", "--key", keyFile},
	} {
		_, errOut, code := captureCommand(t, func() int { return cmdImport(p, args) })
		if code != 1 || !strings.Contains(errOut, "missing.scfg") {
			t.Fatalf("import %v got code=%d stderr=%q, want config error", args, code, errOut)
		}
	}
	if _, err := os.Stat(p.State); !os.IsNotExist(err) {
		t.Fatalf("import with a broken config wrote state: %v", err)
	}

	if _, err := importer.ImportAccountFile(t.Context(), storage.New(p.State), importer.AccountFileOptions{Name: "work", KeyPath: keyFile}); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := captureCommand(t, func() int { return cmdAccount(p, []string{"show", "work"}) })
	if code != 1 || !strings.Contains(errOut, "config unavailable") || strings.Contains(out, "not in config") || strings.Contains(out, "orphaned") || strings.Contains(out, "interrupted rotation") {
		t.Fatalf("account show got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// A key left staged by an interrupted rotation is reported.
	if err := os.WriteFile(storage.New(p.State).AccountKeyNextPath("work"), []byte("staged"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, _ = captureCommand(t, func() int { return cmdAccount(p, []string{"show", "work"}) })
	if !strings.Contains(out, "account.key.next (interrupted rotation") {
		t.Fatalf("account show does not report the staged key: %q", out)
	}
}

func TestCLIImportUsageAndEdgeErrors(t *testing.T) {
	p := &paths.Paths{State: t.TempDir()}

	// Flags after path hint.
	_, errOut, code := captureCommand(t, func() int { return cmdImport(p, []string{"/etc/letsencrypt", "--dry-run"}) })
	if code != 2 || !strings.Contains(errOut, "flags must appear before <path>") {
		t.Fatalf("flags after path got code=%d stderr=%q", code, errOut)
	}

	// File passed to auto-detect import.
	tmpFile := filepath.Join(t.TempDir(), "account.key")
	_ = os.WriteFile(tmpFile, []byte("x"), 0o600)
	_, errOut, code = captureCommand(t, func() int { return cmdImport(p, []string{tmpFile}) })
	if code != 2 || !strings.Contains(errOut, "is a file, not a directory") {
		t.Fatalf("file path got code=%d stderr=%q", code, errOut)
	}

	// --proxy without --verify.
	_, errOut, code = captureCommand(t, func() int {
		return cmdImport(p, []string{"account", "--name", "a", "--key", tmpFile, "--proxy", "http://127.0.0.1:8080"})
	})
	if code != 2 || !strings.Contains(errOut, "--proxy requires --verify") {
		t.Fatalf("proxy without verify got code=%d stderr=%q", code, errOut)
	}

	// --ca and --directory conflict.
	_, errOut, code = captureCommand(t, func() int {
		return cmdImport(p, []string{"account", "--name", "a", "--key", tmpFile, "--ca", "letsencrypt", "--directory", "https://example.invalid/dir"})
	})
	if code != 2 || !strings.Contains(errOut, "mutually exclusive") {
		t.Fatalf("ca+directory conflict got code=%d stderr=%q", code, errOut)
	}

	// `import cert` alias works.
	leafPEM, keyPEM := makeTestLeafAndKeyPEM(t, []string{"alias.example"})
	dir := t.TempDir()
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	_ = os.WriteFile(certFile, leafPEM, 0o644)
	_ = os.WriteFile(keyFile, keyPEM, 0o600)
	out, errOut, code := captureCommand(t, func() int {
		return cmdImport(p, []string{"cert", "--name", "alias.example", "--fullchain", certFile, "--key", keyFile})
	})
	if code != 0 || !strings.Contains(out, "imported 1 certificate") {
		t.Fatalf("import cert alias got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}
