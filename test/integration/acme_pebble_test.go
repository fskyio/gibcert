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
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPebbleRealHTTP01StandaloneAndWebroot(t *testing.T) {
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{
		DNSServer: chall.DNSAddr,
	})
	roots := pebble.RootCertPool(t)

	t.Run("standalone", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, "state")
		deployDir := filepath.Join(work, "deploy")
		if err := os.MkdirAll(deployDir, 0o755); err != nil {
			t.Fatal(err)
		}
		listenAddr := fmt.Sprintf("127.0.0.1:%d", pebble.HTTPPort)

		cfgText := fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}

certificate standalone-http {
	account pebble
	names a.http.example.test b.http.example.test

	challenge http-01 {
		listen %q
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`,
			pebble.DirectoryURL,
			listenAddr,
			filepath.Join(deployDir, "fullchain.pem"),
			filepath.Join(deployDir, "privkey.pem"),
		)
		cfgPath := filepath.Join(work, "gibcert.scfg")
		if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
			t.Fatal(err)
		}

		mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")
		verifyFullchainPEM(t, filepath.Join(deployDir, "fullchain.pem"), []string{"a.http.example.test", "b.http.example.test"}, roots)

		// Standalone helper listener must be shut down after issuance.
		if conn, err := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Fatalf("standalone HTTP-01 listener %s still open after apply", listenAddr)
		}
	})

	t.Run("webroot", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, "state")
		webroot := filepath.Join(work, "webroot")
		deployDir := filepath.Join(work, "deploy")
		for _, d := range []string{webroot, deployDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", pebble.HTTPPort))
		if err != nil {
			t.Fatalf("listen webroot HTTP server: %v", err)
		}
		srv := &http.Server{Handler: http.FileServer(http.Dir(webroot))}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		cfgText := fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}

certificate webroot-http {
	account pebble
	names webroot.example.test

	challenge http-01 {
		webroot %q
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`,
			pebble.DirectoryURL,
			webroot,
			filepath.Join(deployDir, "fullchain.pem"),
			filepath.Join(deployDir, "privkey.pem"),
		)
		cfgPath := filepath.Join(work, "gibcert.scfg")
		if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
			t.Fatal(err)
		}

		mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")
		verifyFullchainPEM(t, filepath.Join(deployDir, "fullchain.pem"), []string{"webroot.example.test"}, roots)

		// Challenge token file should be removed from webroot after validation.
		entries, err := os.ReadDir(filepath.Join(webroot, ".well-known", "acme-challenge"))
		if err == nil && len(entries) != 0 {
			t.Fatalf("webroot challenge files not cleaned up: %v", entries)
		}
	})
}

func TestPebbleRealTLSALPN01Standalone(t *testing.T) {
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{
		DNSServer: chall.DNSAddr,
	})
	roots := pebble.RootCertPool(t)

	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	deployDir := filepath.Join(work, "deploy")
	if err := os.MkdirAll(deployDir, 0o755); err != nil {
		t.Fatal(err)
	}
	listenAddr := fmt.Sprintf("127.0.0.1:%d", pebble.TLSPort)

	cfgText := fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}

certificate alpn {
	account pebble
	names a.alpn.example.test b.alpn.example.test

	challenge tls-alpn-01 {
		listen %q
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`,
		pebble.DirectoryURL,
		listenAddr,
		filepath.Join(deployDir, "fullchain.pem"),
		filepath.Join(deployDir, "privkey.pem"),
	)
	cfgPath := filepath.Join(work, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")
	verifyFullchainPEM(t, filepath.Join(deployDir, "fullchain.pem"), []string{"a.alpn.example.test", "b.alpn.example.test"}, roots)

	if conn, err := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("standalone TLS-ALPN-01 listener %s still open after apply", listenAddr)
	}
}

func TestPebbleLifecycleEABProfileRotateRevokeDeactivate(t *testing.T) {
	chall := startChallTestSrv(t)
	const (
		eabKID    = "kid-integration"
		eabSecret = "integration-eab-hmac-secret-0123456789"
	)
	pebble := startPebble(t, pebbleOptions{
		DNSServer:   chall.DNSAddr,
		EABRequired: true,
		EABKeys:     map[string]string{eabKID: eabSecret},
	})
	roots := pebble.RootCertPool(t)

	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	deployDir := filepath.Join(work, "deploy")
	if err := os.MkdirAll(deployDir, 0o755); err != nil {
		t.Fatal(err)
	}
	listenAddr := fmt.Sprintf("127.0.0.1:%d", pebble.HTTPPort)

	// 1. Without EAB, registration must fail against Pebble.
	noEABCfg := fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}

certificate lifecycle {
	account pebble
	names lifecycle.example.test

	challenge http-01 {
		listen %q
	}
}
`, pebble.DirectoryURL, listenAddr)
	noEABPath := filepath.Join(work, "no-eab.scfg")
	if err := os.WriteFile(noEABPath, []byte(noEABCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runGibcert(t, pebble.Env(), "--config", noEABPath, "--state-dir", filepath.Join(work, "state-no-eab"), "apply", "--yes"); err == nil {
		t.Fatalf("apply without EAB succeeded unexpectedly:\n%s", out)
	}

	// 2. With EAB + shortlived profile, issuance succeeds with ~6d validity.
	hmacFile := filepath.Join(work, "eab.key")
	if err := os.WriteFile(hmacFile, []byte(eabSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgText := fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
	eab {
		kid %q
		hmac-key {
			file %q
		}
	}
}

certificate lifecycle {
	account pebble
	profile shortlived
	names lifecycle.example.test

	challenge http-01 {
		listen %q
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`,
		pebble.DirectoryURL,
		eabKID,
		hmacFile,
		listenAddr,
		filepath.Join(deployDir, "fullchain.pem"),
		filepath.Join(deployDir, "privkey.pem"),
	)
	cfgPath := filepath.Join(work, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")
	leaf1 := verifyFullchainPEM(t, filepath.Join(deployDir, "fullchain.pem"), []string{"lifecycle.example.test"}, roots)
	lifetime := leaf1.NotAfter.Sub(leaf1.NotBefore)
	if lifetime > 10*24*time.Hour {
		t.Fatalf("shortlived profile cert lifetime = %s, want <= 10d", lifetime)
	}

	// 3. Rotate account key against Pebble and verify re-issuance + deploy succeeds with the new key.
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "account", "rotate-key", "pebble")
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "issue", "lifecycle")
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "deploy", "lifecycle")
	leaf2 := verifyFullchainPEM(t, filepath.Join(deployDir, "fullchain.pem"), []string{"lifecycle.example.test"}, roots)
	if leaf2.SerialNumber.Cmp(leaf1.SerialNumber) == 0 {
		t.Fatal("issue after account key rollover did not issue a new certificate serial")
	}

	// 4. Revoke the certificate against Pebble.
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "revoke", "--yes", "lifecycle")

	// Even a forced re-import of the deployed copy must leave it revoked.
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir,
		"import", "pem", "--force", "--name", "lifecycle",
		"--fullchain", filepath.Join(deployDir, "fullchain.pem"), "--key", filepath.Join(deployDir, "privkey.pem"))
	if err := os.Remove(filepath.Join(deployDir, "fullchain.pem")); err != nil {
		t.Fatal(err)
	}
	if out, err := runGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "deploy", "lifecycle"); err == nil {
		t.Fatalf("deployed a revoked certificate:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(deployDir, "fullchain.pem")); !os.IsNotExist(err) {
		t.Fatalf("revoked fullchain was restored: %v", err)
	}
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "renew", "--no-jitter")
	leaf3 := verifyFullchainPEM(t, filepath.Join(deployDir, "fullchain.pem"), []string{"lifecycle.example.test"}, roots)
	if leaf3.SerialNumber.Cmp(leaf2.SerialNumber) == 0 {
		t.Fatal("renew kept the revoked certificate")
	}

	// Deactivation must be refused while the account is still referenced in config/state.
	if out, err := runGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "account", "deactivate", "--yes", "pebble"); err == nil {
		t.Fatalf("account deactivate succeeded while account was still in use:\n%s", out)
	}

	// Remove the certificate from local state and drop account/cert from config
	// (keeping an unrelated local-CA cert so prune/deactivate accepts the config as non-empty),
	// while keeping a backup of the state directory to verify Pebble rejects the deactivated key.
	acctBackupDir := filepath.Join(work, "state-backup")
	copyDir(t, stateDir, acctBackupDir)
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "delete", "--yes", "lifecycle")
	retiredCfg := `
ca keep-local {
	type local
	common-name "Unrelated Local CA"
}

certificate keep-unrelated {
	ca keep-local
	names unrelated.example.test
}
`
	retiredCfgPath := filepath.Join(work, "retired.scfg")
	if err := os.WriteFile(retiredCfgPath, []byte(retiredCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Deactivate the account against Pebble; local account state is removed
	// and Pebble refuses the deactivated account key.
	mustGibcert(t, pebble.Env(), "--config", retiredCfgPath, "--state-dir", stateDir, "account", "deactivate", "--yes", "pebble")
	if out, err := runGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", acctBackupDir, "issue", "lifecycle"); err == nil {
		t.Fatalf("issue succeeded with a deactivated Pebble account:\n%s", out)
	} else if !strings.Contains(strings.ToLower(out), "deactivated") && !strings.Contains(strings.ToLower(out), "unauthorized") && !strings.Contains(strings.ToLower(out), "invalid") {
		t.Logf("issue with deactivated account failed as expected with output:\n%s", out)
	}
}
