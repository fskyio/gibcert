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
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/importer"
	"gitfield.org/fsky/gibcert/internal/logging"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/plan"
	"gitfield.org/fsky/gibcert/internal/renew"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func TestHelpVersionAndSubcommandUsage(t *testing.T) {
	out, errOut, code := captureCommand(t, func() int { return cmdHelp(nil) })
	if code != 0 || !strings.Contains(out, "usage: gibcert") {
		t.Fatalf("cmdHelp got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdHelp([]string{"show"}) })
	if code != 0 || !strings.Contains(out, "usage: gibcert show <certificate>") {
		t.Fatalf("cmdHelp show got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdHelp([]string{"missing"}) })
	if code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("cmdHelp missing got code=%d stderr=%q", code, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdVersion(nil) })
	if code != 0 || !strings.Contains(out, "gibcert") {
		t.Fatalf("cmdVersion got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdVersion([]string{"extra"}) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert version") {
		t.Fatalf("cmdVersion extra got code=%d stderr=%q", code, errOut)
	}
}

func TestCheckPlanListShowAndCACommands(t *testing.T) {
	p := localConfigPaths(t)

	out, errOut, code := captureCommand(t, func() int { return cmdCheck(p, nil) })
	if code != 0 || !strings.Contains(out, "ok:") || !strings.Contains(out, "1 certificate") {
		t.Fatalf("cmdCheck got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	out, errOut, code = captureCommand(t, func() int { return cmdPlan(p, nil) })
	if code != 0 || !strings.Contains(out, "planned changes:") || !strings.Contains(out, "certificate example.com") {
		t.Fatalf("cmdPlan got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdPlan(p, []string{"extra"}) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert plan") {
		t.Fatalf("cmdPlan extra got code=%d stderr=%q", code, errOut)
	}

	out, errOut, code = captureCommand(t, func() int { return cmdList(p, nil) })
	if code != 0 || !strings.Contains(out, "example.com") || !strings.Contains(out, "local:dev") {
		t.Fatalf("cmdList got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdList(p, []string{"extra"}) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert list") {
		t.Fatalf("cmdList extra got code=%d stderr=%q", code, errOut)
	}

	out, errOut, code = captureCommand(t, func() int { return cmdShow(p, []string{"example.com"}) })
	if code != 0 || !strings.Contains(out, "certificate: example.com") || !strings.Contains(out, "issuer:") {
		t.Fatalf("cmdShow got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdShow(p, nil) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert show") {
		t.Fatalf("cmdShow usage got code=%d stderr=%q", code, errOut)
	}

	out, errOut, code = captureCommand(t, func() int { return cmdCA(p, []string{"list"}) })
	if code != 0 || !strings.Contains(out, "dev") || !strings.Contains(out, "local") {
		t.Fatalf("cmdCA list got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdCA(p, []string{"show", "dev"}) })
	if code != 0 || !strings.Contains(out, "ca:") || !strings.Contains(out, "common name") {
		t.Fatalf("cmdCA show got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdCA(p, []string{"bogus"}) })
	if code != 2 || !strings.Contains(errOut, "unknown ca command") {
		t.Fatalf("cmdCA bogus got code=%d stderr=%q", code, errOut)
	}
}

func TestApplyDoesNotReportUnchangedDeploysOnIssuanceFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gibcert.scfg")
	deployDir := filepath.Join(dir, "deployed")
	cfg := fmt.Sprintf(`
ca dev {
  type local
}
group web {
  ca dev
  deploy angie {
    fullchain %s/{cert}/fullchain.pem
    key %s/{cert}/key.pem
  }
}
certificate first.example {
  groups web
  names first.example
}
certificate failing.example {
  groups web
  names failing.example
  key {
    type ecdsa
    curve p256
    reuse
  }
  renew {
    before-expiry 100d
  }
}
certificate last.example {
  groups web
  names last.example
}
`, deployDir, deployDir)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: cfgPath, State: filepath.Join(dir, "state")}
	if out, errOut, code := captureCommand(t, func() int { return cmdApply(p, []string{"--yes"}) }); code != 0 {
		t.Fatalf("initial apply got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	store := storage.New(p.State)
	if err := os.WriteFile(store.CertPaths("failing.example").Key, []byte("invalid key"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := captureCommand(t, func() int { return cmdApply(p, []string{"--yes"}) })
	if code != 1 || !strings.Contains(errOut, "read existing cert key") {
		t.Fatalf("failed apply got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(out, "certificate failing.example: resign") {
		t.Fatalf("expected pending re-signing, got stdout=%q", out)
	}
	if strings.Contains(out, "angie: up to date") {
		t.Fatalf("unchanged targets reported during failed apply: %q", out)
	}
}

// TestInterruptedIssuanceIsFinished stops an issuance when only some of the
// stored files are replaced, as a full disk or a crash can.
func TestInterruptedIssuanceIsFinished(t *testing.T) {
	p := localConfigPaths(t)
	run := func(wantCode int, cmd func(*paths.Paths, []string) int, args ...string) string {
		t.Helper()
		out, errOut, code := captureCommand(t, func() int { return cmd(p, args) })
		if code != wantCode {
			t.Fatalf("%v: code=%d, want %d; stdout=%q stderr=%q", args, code, wantCode, out, errOut)
		}
		return errOut
	}
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deployDir := filepath.Join(filepath.Dir(p.Config), "deploy")
	deployedChain, deployedKey := filepath.Join(deployDir, "fullchain.pem"), filepath.Join(deployDir, "privkey.pem")
	stored := storage.New(p.State).CertPaths("example.com")

	run(0, cmdApply, "--yes")
	oldChain, oldKey := read(stored.Fullchain), read(stored.Key)

	// The key and the leaf get replaced, but not the full chain.
	if err := os.Remove(stored.Fullchain); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stored.Fullchain, "in the way"), 0o755); err != nil {
		t.Fatal(err)
	}
	run(1, cmdIssue, "--new-key", "example.com")
	if err := os.RemoveAll(stored.Fullchain); err != nil {
		t.Fatal(err)
	}
	write(stored.Fullchain, oldChain)
	newCert := read(stored.Cert)
	if strings.HasPrefix(oldChain, newCert) || read(stored.Key) == oldKey {
		t.Fatal("the issuance was not interrupted halfway")
	}

	if errOut := run(1, cmdDeploy, "example.com"); !strings.Contains(errOut, "do not belong together") {
		t.Fatalf("deploy of mixed material got %q", errOut)
	}
	if read(deployedChain) != oldChain || read(deployedKey) != oldKey {
		t.Fatal("deploy replaced working files with mixed material")
	}

	// The next run finishes the issuance instead of repeating it.
	run(0, cmdRenew, "--no-jitter")
	if !strings.HasPrefix(read(deployedChain), newCert) {
		t.Fatal("renew did not deploy the certificate of the interrupted issuance")
	}
	if _, err := tls.LoadX509KeyPair(deployedChain, deployedKey); err != nil {
		t.Fatalf("deployed material: %v", err)
	}

	// Earlier versions could leave a mix that cannot be finished. It is
	// replaced, although the leaf by itself is current.
	write(stored.Fullchain, oldChain)
	run(0, cmdRenew, "--no-jitter")
	if strings.HasPrefix(read(deployedChain), newCert) {
		t.Fatal("renew kept a certificate whose files do not belong together")
	}
	if _, err := tls.LoadX509KeyPair(deployedChain, deployedKey); err != nil {
		t.Fatalf("deployed material: %v", err)
	}
}

// TestRevokedCertificateIsReplaced checks that every command agrees on a
// revoked certificate: it is not deployed, and it is due until replaced.
func TestRevokedCertificateIsReplaced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	for _, tt := range []struct {
		name, reason string
		certKey      bool // signed the revocation
	}{
		{"superseded", "superseded", false},
		{"key-compromise", "key-compromise", false},
		{"superseded by certificate key", "superseded", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			chain, key := filepath.Join(dir, "deploy", "fullchain.pem"), filepath.Join(dir, "deploy", "privkey.pem")
			p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
			if err := os.WriteFile(p.Config, []byte(fmt.Sprintf(`
ca dev {
  type local
}
certificate example.com {
  ca dev
  names example.com
  key {
    type ecdsa
    curve p256
    reuse
  }
  deploy local {
    fullchain %s
    key %s
  }
}
`, chain, key)), 0o644); err != nil {
				t.Fatal(err)
			}
			run := func(wantCode int, wantOutput string, cmd func(*paths.Paths, []string) int, args ...string) {
				t.Helper()
				out, errOut, code := captureCommand(t, func() int { return cmd(p, args) })
				if code != wantCode || !strings.Contains(out+errOut, wantOutput) {
					t.Fatalf("%v: code=%d, want %d with %q; stdout=%q stderr=%q", args, code, wantCode, wantOutput, out, errOut)
				}
			}
			deployed := func() [2]string {
				t.Helper()
				if _, err := tls.LoadX509KeyPair(chain, key); err != nil {
					t.Fatalf("deployed material: %v", err)
				}
				c, err1 := os.ReadFile(chain)
				k, err2 := os.ReadFile(key)
				if err := errors.Join(err1, err2); err != nil {
					t.Fatal(err)
				}
				return [2]string{string(c), string(k)}
			}

			run(0, "", cmdApply, "--yes")
			before := deployed()
			store := storage.New(p.State)
			meta, err := store.LoadCertMeta("example.com")
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			meta.RevokedAt, meta.RevocationReason, meta.RetireKey = &now, tt.reason, tt.certKey
			if err := store.SaveCertMeta("example.com", *meta); err != nil {
				t.Fatal(err)
			}

			run(0, "revoked", cmdList)
			run(0, "certificate example.com: resign (certificate revoked)", cmdPlan)
			run(1, "was revoked", cmdDeploy, "example.com")
			run(1, "was revoked", cmdDeploy, "--all")

			// As long as replacing it fails, it stays due and is not deployed.
			if err := os.Chmod(store.CertDir("example.com"), 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(store.CertDir("example.com"), 0o700) })
			run(1, "permission denied", cmdRenew, "--no-jitter")
			run(1, "permission denied", cmdApply, "--yes")
			run(1, "was revoked", cmdDeploy, "--all")
			if deployed() != before {
				t.Fatal("a failed replacement changed the deployed files")
			}
			if err := os.Chmod(store.CertDir("example.com"), 0o700); err != nil {
				t.Fatal(err)
			}

			run(0, "", cmdRenew, "--no-jitter")
			after := deployed()
			if after[0] == before[0] {
				t.Fatal("renew did not replace the revoked certificate")
			}
			if reused := after[1] == before[1]; reused != (tt.name == "superseded") {
				t.Fatalf("key reused = %v", reused)
			}
			run(0, "no changes", cmdPlan)
			run(0, "", cmdRenew, "--no-jitter")
			if deployed() != after {
				t.Fatal("the replacement was replaced again")
			}
		})
	}
}

// Changing what a local CA signs must reach every certificate, in the way that
// plan announced it, and only once.
func TestLocalCAChangesReachEveryCertificate(t *testing.T) {
	dir := t.TempDir()
	p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
	configure := func(settings string) {
		t.Helper()
		var cfg strings.Builder
		cfg.WriteString("ca dev {\n  type local\n}\n")
		for _, name := range []string{"a", "b"} {
			fmt.Fprintf(&cfg, `
certificate %[1]s.example {
  ca dev
  names %[1]s.example
  %[2]s
  deploy local {
    fullchain %[3]s
  }
}
`, name, settings, filepath.Join(dir, name+".pem"))
		}
		if err := os.WriteFile(p.Config, []byte(cfg.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(cmd func(*paths.Paths, []string) int, args ...string) string {
		t.Helper()
		out, errOut, code := captureCommand(t, func() int { return cmd(p, args) })
		if code != 0 {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, out, errOut)
		}
		return out
	}
	verify := func(wantLifetime time.Duration) {
		t.Helper()
		caPEM, err := os.ReadFile(storage.New(p.State).CAPaths("dev").Cert)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(caPEM)
		for _, name := range []string{"a", "b"} {
			data, err := os.ReadFile(filepath.Join(dir, name+".pem"))
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := storage.Material{Cert: data}.Leaf()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name + ".example"}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if got := time.Until(leaf.NotAfter).Round(time.Hour); got != wantLifetime {
				t.Errorf("%s is valid for %s, want %s", name, got, wantLifetime)
			}
		}
	}
	settled := func() {
		t.Helper()
		if out := run(cmdPlan); !strings.Contains(out, "no changes") {
			t.Fatalf("still planning changes: %s", out)
		}
	}
	const day = 24 * time.Hour

	configure("")
	run(cmdApply, "--yes")
	verify(90 * day)
	settled()

	configure("valid-for 30d")
	if out := run(cmdPlan); strings.Count(out, "resign (certificate validity differs from configuration)") != 2 {
		t.Fatalf("plan after changing valid-for: %s", out)
	}
	run(cmdRenew, "--no-jitter")
	verify(30 * day)
	settled()

	if err := os.RemoveAll(storage.New(p.State).CADir("dev")); err != nil {
		t.Fatal(err)
	}
	if out := run(cmdPlan); strings.Count(out, ": resign (") != 2 {
		t.Fatalf("plan without the CA: %s", out)
	}
	run(cmdApply, "--yes")
	verify(30 * day)
	settled()
}

func TestRevokeSaysWhatHappensNext(t *testing.T) {
	ca := newFakeCA(t, nil)
	dir := t.TempDir()
	p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
	if err := os.WriteFile(p.Config, []byte(fmt.Sprintf(`
ca test {
  type acme
  directory %s/directory
}
certificate example.com {
  ca test
  names example.com
  challenge http-01 {
    webroot %s
  }
}
`, ca.srv.URL, dir)), 0o644); err != nil {
		t.Fatal(err)
	}
	store := storage.New(p.State)
	saveLiveAccount(t, store, ca, "ca:test")
	leaf, key := makeTestLeafAndKeyPEM(t, []string{"example.com"})
	if _, err := store.CommitCert("example.com", storage.CertGeneration{
		Material: storage.Material{Cert: leaf, Fullchain: leaf, Key: key},
		Meta:     storage.CertMeta{Name: "example.com", Account: "ca:test", CA: "test", IssuerType: "acme", Directory: ca.srv.URL + "/directory"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	out, errOut, code := captureCommand(t, func() int { return cmdRevoke(p, []string{"--yes", "example.com"}) })
	if code != 0 || !strings.Contains(out, "still in the config") {
		t.Fatalf("revoke got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdPlan(p, nil) })
	if code != 0 || !strings.Contains(out, "certificate example.com: renew (certificate revoked)") {
		t.Fatalf("plan got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

// An imported certificate has no account that could revoke it. Its own key can,
// at the CA that is recorded, named, or configured, in this order.
func TestRevokeWithCertKeyFindsTheCA(t *testing.T) {
	ca := newFakeCA(t, nil)
	directory := ca.srv.URL + "/directory"
	other := newFakeCA(t, nil).srv.URL + "/directory"

	for _, tt := range []struct {
		name       string
		meta       storage.CertMeta
		configured string // directory of the configured CA, if any
		args       []string
		code       int
		want       string
	}{
		{"account needed", storage.CertMeta{}, "", nil, 1, "gibcert revoke --cert-key example.com"},
		{"account not stored", storage.CertMeta{Account: "lost", Directory: directory}, "", nil, 1, "gibcert revoke --cert-key example.com"},
		{"recorded", storage.CertMeta{Account: "lost", Directory: directory}, "", []string{"--cert-key"}, 0, "revoked (unspecified)"},
		{"recorded, not configured", storage.CertMeta{Directory: directory}, other, []string{"--cert-key"}, 0, "revoked"},
		{"directory flag", storage.CertMeta{}, "", []string{"--cert-key", "--directory", directory}, 0, "revoked"},
		{"directory flag over recorded", storage.CertMeta{Directory: other}, "", []string{"--cert-key", "--directory", directory}, 0, "revoked"},
		{"ca flag", storage.CertMeta{}, directory, []string{"--cert-key", "--ca", "test"}, 0, "revoked"},
		{"configured", storage.CertMeta{}, directory, []string{"--cert-key"}, 0, "revoked"},
		{"unknown", storage.CertMeta{}, "", []string{"--cert-key"}, 1, "name it with --ca or --directory"},
		{"local", storage.CertMeta{IssuerType: "local", CA: "dev", Directory: "local:dev"}, "", []string{"--cert-key", "--directory", directory}, 1, "cannot be revoked via ACME"},
		{"unknown ca", storage.CertMeta{}, directory, []string{"--cert-key", "--ca", "nope"}, 2, "unknown ca"},
		{"both flags", storage.CertMeta{}, directory, []string{"--cert-key", "--ca", "test", "--directory", directory}, 2, "mutually exclusive"},
		{"ca flag with account", storage.CertMeta{Account: "lost", Directory: directory}, directory, []string{"--ca", "test"}, 2, "require --cert-key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
			if tt.configured != "" {
				if err := os.WriteFile(p.Config, []byte(fmt.Sprintf(`
ca test {
  type acme
  directory %s
}
certificate example.com {
  ca test
  names example.com
  challenge http-01 {
    webroot %s
  }
}
`, tt.configured, dir)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			store := storage.New(p.State)
			leaf, key := makeTestLeafAndKeyPEM(t, []string{"example.com"})
			tt.meta.Name = "example.com"
			if _, err := store.CommitCert("example.com", storage.CertGeneration{
				Material: storage.Material{Cert: leaf, Fullchain: leaf, Key: key},
				Meta:     tt.meta,
			}, time.Now()); err != nil {
				t.Fatal(err)
			}

			before := ca.revocationCount()
			out, errOut, code := captureCommand(t, func() int {
				return cmdRevoke(p, append(tt.args, "--yes", "example.com"))
			})
			if code != tt.code || !strings.Contains(out+errOut, tt.want) {
				t.Fatalf("code=%d, want %d with %q; stdout=%q stderr=%q", code, tt.code, tt.want, out, errOut)
			}
			revoked := code == 0
			if asked := ca.revocationCount() != before; asked != revoked {
				t.Fatalf("exit %d, but asked the CA to revoke = %v", code, asked)
			}
			meta, err := store.LoadCertMeta("example.com")
			if err != nil {
				t.Fatal(err)
			}
			if (meta.RevokedAt != nil) != revoked || meta.KeyRetired() != revoked {
				t.Fatalf("metadata after exit %d: %+v", code, meta)
			}
			if meta.Account != tt.meta.Account {
				t.Fatalf("account got %q, want %q", meta.Account, tt.meta.Account)
			}
		})
	}
}

// Reissue needs a configured certificate. Rejecting it up front avoids revoking
// a certificate that cannot be replaced.
func TestRevokeReissueChecksConfigBeforeRevoking(t *testing.T) {
	ca := newFakeCA(t, nil)
	directory := ca.srv.URL + "/directory"
	dir := t.TempDir()
	p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
	if err := os.WriteFile(p.Config, []byte(fmt.Sprintf(`
ca test {
  type acme
  directory %s
}
certificate other.example {
  ca test
  names other.example
  challenge http-01 {
    webroot %s
  }
}
`, directory, dir)), 0o644); err != nil {
		t.Fatal(err)
	}
	store := storage.New(p.State)
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	acctKey, err := storage.GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(store.AccountDir("ca:test"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(store.AccountKeyPath("ca:test"), acctKey); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAccountMeta("ca:test", storage.AccountMeta{
		URL:       ca.srv.URL + "/acct/1",
		Directory: directory,
	}); err != nil {
		t.Fatal(err)
	}
	leaf, key := makeTestLeafAndKeyPEM(t, []string{"old.example"})
	if _, err := store.CommitCert("old.example", storage.CertGeneration{
		Material: storage.Material{Cert: leaf, Fullchain: leaf, Key: key},
		Meta:     storage.CertMeta{Name: "old.example", Account: "ca:test", Directory: directory},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"account key": {"--reissue", "--yes", "old.example"},
		"cert key":    {"--cert-key", "--ca", "test", "--reissue", "--yes", "old.example"},
	} {
		t.Run(name, func(t *testing.T) {
			before := ca.revocationCount()
			out, errOut, code := captureCommand(t, func() int {
				return cmdRevoke(p, args)
			})
			if code != 1 || !strings.Contains(out+errOut, "not in config") {
				t.Fatalf("code=%d, want 1 with missing config error; stdout=%q stderr=%q", code, out, errOut)
			}
			if ca.revocationCount() != before {
				t.Fatal("CA was asked to revoke before validating --reissue")
			}
			meta, err := store.LoadCertMeta("old.example")
			if err != nil {
				t.Fatal(err)
			}
			if meta.RevokedAt != nil {
				t.Fatalf("metadata marked revoked: %+v", meta)
			}
		})
	}
}

func TestStorageOnlyListShowRenameDeleteCommands(t *testing.T) {
	p := &paths.Paths{
		Config: filepath.Join(t.TempDir(), "missing.scfg"),
		State:  t.TempDir(),
	}
	store := storage.New(p.State)
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(24 * time.Hour).UTC()
	if err := store.SaveCertMeta("orphan.example", storage.CertMeta{
		Name:       "orphan.example",
		Account:    "letsencrypt",
		IssuerType: "acme",
		Directory:  "https://ca.example/directory",
		Names:      []string{"orphan.example"},
		NotAfter:   notAfter,
	}); err != nil {
		t.Fatal(err)
	}

	out, errOut, code := captureCommand(t, func() int { return cmdList(p, nil) })
	if code != 1 || !strings.Contains(errOut, "config unavailable") || !strings.Contains(out, "orphan.example") {
		t.Fatalf("storage-only list got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdShow(p, []string{"orphan.example"}) })
	if code != 0 || !strings.Contains(out, "not in config") || !strings.Contains(out, "orphan.example") {
		t.Fatalf("orphan show got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	out, errOut, code = captureCommand(t, func() int { return cmdRename(p, []string{"orphan.example", "renamed.example"}) })
	if code != 0 || !strings.Contains(out, "renamed to renamed.example") {
		t.Fatalf("cmdRename got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(store.CertDir("orphan.example")); !os.IsNotExist(err) {
		t.Fatalf("old cert dir still exists: %v", err)
	}
	if meta, err := store.LoadCertMeta("renamed.example"); err != nil || meta.Name != "renamed.example" {
		t.Fatalf("renamed metadata got meta=%#v err=%v", meta, err)
	}

	out, errOut, code = captureCommand(t, func() int { return cmdDelete(p, []string{"--yes", "renamed.example"}) })
	if code != 0 || !strings.Contains(out, "local state deleted") {
		t.Fatalf("cmdDelete got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(store.CertDir("renamed.example")); !os.IsNotExist(err) {
		t.Fatalf("deleted cert dir still exists: %v", err)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdDelete(p, []string{"--yes", "--reason", "nonsense", "renamed.example"}) })
	if code != 2 || !strings.Contains(errOut, "unknown revocation reason") {
		t.Fatalf("cmdDelete bad reason got code=%d stderr=%q", code, errOut)
	}
}

func TestImportDispatchAndRunImportOutput(t *testing.T) {
	p := &paths.Paths{State: t.TempDir()}
	_, errOut, code := captureCommand(t, func() int { return cmdImport(p, nil) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert import") {
		t.Fatalf("cmdImport empty got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdImport(p, []string{"unknown"}) })
	if code != 2 || !strings.Contains(errOut, "unknown import source") {
		t.Fatalf("cmdImport unknown got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdImportClient(p, "acme.sh", nil) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert import") {
		t.Fatalf("cmdImportClient usage got code=%d stderr=%q", code, errOut)
	}
	var only stringList
	if only.String() != "" {
		t.Fatalf("empty stringList got %q", only.String())
	}
	if err := only.Set("example.com"); err != nil {
		t.Fatal(err)
	}
	if only.String() != "example.com" {
		t.Fatalf("stringList got %q", only.String())
	}

	out, errOut, code := captureCommand(t, func() int {
		return runImportReport(p, true, false, func(*storage.Store) (*importer.ImportReport, error) {
			return &importer.ImportReport{
				Client:   "certbot",
				Detected: true,
				Results: []importer.Result{
					{Kind: importer.KindAccount, Source: "abc123", Name: "letsencrypt", NameReason: "matched config", Status: importer.StatusPlanned, Detail: "ECDSA P-256"},
					{Kind: importer.KindCert, Source: "example.com", Name: "stored.example", Status: importer.StatusPlanned, Detail: "dry run"},
					{Kind: importer.KindCert, Source: "skip.example", Status: importer.StatusSkipped},
				},
			}, nil
		})
	})
	if code != 0 ||
		!strings.Contains(out, "detected client: certbot") ||
		!strings.Contains(out, "account/abc123 -> letsencrypt [matched config]") ||
		!strings.Contains(out, "cert/example.com -> stored.example") ||
		!strings.Contains(out, "dry-run: 1 account, 1 certificate planned") {
		t.Fatalf("runImportReport dry run got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int {
		return runImportReport(p, false, false, func(*storage.Store) (*importer.ImportReport, error) {
			return nil, errors.New("boom")
		})
	})
	if code != 1 || !strings.Contains(errOut, "boom") {
		t.Fatalf("runImportReport error got code=%d stderr=%q", code, errOut)
	}
}

func TestCompletionCommands(t *testing.T) {
	out, errOut, code := captureCommand(t, func() int { return cmdCompletion([]string{"bash"}) })
	if code != 0 || !strings.Contains(out, "complete -F _gibcert gibcert") {
		t.Fatalf("bash completion got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdCompletion([]string{"fish"}) })
	if code != 0 || !strings.Contains(out, "complete -c gibcert") {
		t.Fatalf("fish completion got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdCompletion(nil) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert completion") {
		t.Fatalf("completion usage got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdCompletion([]string{"powershell"}) })
	if code != 2 || !strings.Contains(errOut, "unknown shell") {
		t.Fatalf("completion unknown got code=%d stderr=%q", code, errOut)
	}

	p := completionConfigPaths(t)
	store := storage.New(p.State)
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(store.CertDir("stored.example"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, _, code = captureCommand(t, func() int { return cmdInternalComplete(p, []string{"certs"}) })
	if code != 0 || !strings.Contains(out, "configured.example") || !strings.Contains(out, "stored.example") {
		t.Fatalf("__complete certs got code=%d stdout=%q", code, out)
	}
	out, _, code = captureCommand(t, func() int { return cmdInternalComplete(p, []string{"cas"}) })
	if code != 0 || !strings.Contains(out, "letsencrypt") {
		t.Fatalf("__complete cas got code=%d stdout=%q", code, out)
	}
	out, _, code = captureCommand(t, func() int { return cmdInternalComplete(p, []string{"accounts"}) })
	if code != 0 || !strings.Contains(out, "custom") || !strings.Contains(out, "ca:letsencrypt") {
		t.Fatalf("__complete accounts got code=%d stdout=%q", code, out)
	}
}

func TestCommandUsageAndIdentityHelpers(t *testing.T) {
	p := localConfigPaths(t)
	_, errOut, code := captureCommand(t, func() int { return cmdAccount(p, nil) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert account") {
		t.Fatalf("cmdAccount usage got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdAccount(p, []string{"bogus"}) })
	if code != 2 || !strings.Contains(errOut, "unknown account command") {
		t.Fatalf("cmdAccount bogus got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdAccountRotateKey(p, "../bad") })
	if code != 2 || !strings.Contains(errOut, "invalid account name") {
		t.Fatalf("cmdAccountRotateKey invalid got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdIssue(p, nil) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert issue") {
		t.Fatalf("cmdIssue usage got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdRenew(p, []string{"--max-jitter", "-1s"}) })
	if code != 2 || !strings.Contains(errOut, "--max-jitter must be >= 0") {
		t.Fatalf("cmdRenew bad jitter got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdRevoke(p, []string{"--reason", "mystery", "--yes", "example.com"}) })
	if code != 2 || !strings.Contains(errOut, "unknown revocation reason") {
		t.Fatalf("cmdRevoke bad reason got code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = captureCommand(t, func() int { return cmdApply(p, []string{"extra"}) })
	if code != 2 || !strings.Contains(errOut, "usage: gibcert apply") {
		t.Fatalf("cmdApply usage got code=%d stderr=%q", code, errOut)
	}

	cfg := &config.Config{
		CAs: []*config.CA{
			{Name: "letsencrypt", Type: "acme", Directory: "https://ca.example/directory"},
			{Name: "dev", Type: "local"},
		},
		Accounts:  []*config.Account{{Name: "custom", CA: "letsencrypt", Directory: "https://ca.example/directory"}},
		Providers: []*config.Provider{{Name: "manual", Driver: "manual"}, {Name: "api", Driver: "powerdns"}},
	}
	account, err := findACMEAccount(cfg, "ca:letsencrypt")
	if err != nil || account.Name != "ca:letsencrypt" {
		t.Fatalf("findACMEAccount implicit got account=%#v err=%v", account, err)
	}
	if _, err := findACMEAccount(cfg, "ca:dev"); err == nil {
		t.Fatal("findACMEAccount accepted local CA")
	}
	account, err = config.ACMEAccountForCertificate(cfg, &config.Certificate{Name: "example.com", CA: "letsencrypt"})
	if err != nil || account.Name != "ca:letsencrypt" {
		t.Fatalf("ACMEAccountForCertificate got account=%#v err=%v", account, err)
	}
	manual := &config.Certificate{
		Names: []string{"example.com", "example.net"},
		Challenge: config.ChallengeSpec{Type: "dns-01", Providers: config.ProviderRoutes{
			{Provider: "api"},
			{Provider: "manual", Domains: []string{"example.net"}},
		}},
	}
	if !usesManualDNS(cfg, manual) {
		t.Fatal("usesManualDNS did not detect a manual provider serving one of the names")
	}
	manual.Names = []string{"example.com"}
	if usesManualDNS(cfg, manual) {
		t.Fatal("usesManualDNS reported a manual route that serves none of the names")
	}

	opts := acmeAccountOptions(&config.Account{
		Name:      "custom",
		Directory: "https://ca.example/directory",
		Email:     "admin@example.com",
		EAB: &config.EABSpec{
			KID: "kid",
			HMACKey: config.SecretValue{
				Value: "secret",
			},
		},
	})
	if opts.Name != "custom" || opts.EAB == nil || opts.EAB.HMACKeyValue != "secret" {
		t.Fatalf("acmeAccountOptions got %#v", opts)
	}
}

func TestCommandStatusHelpers(t *testing.T) {
	now := time.Now().UTC()
	if got := certificateStatusLabel(renew.Decision{}, nil, errors.New("bad meta")); got != "meta-error" {
		t.Fatalf("meta-error status got %q", got)
	}
	revokedAt := now
	if got := certificateStatusLabel(renew.Decision{NotAfter: now.Add(time.Hour)}, &storage.CertMeta{RevokedAt: &revokedAt}, nil); got != "revoked" {
		t.Fatalf("revoked status got %q", got)
	}
	if got := certificateStatusLabel(renew.Decision{}, nil, nil); got != "missing" {
		t.Fatalf("missing status got %q", got)
	}
	if got := certificateStatusLabel(renew.Decision{Due: true, Reason: "certificate expired", NotAfter: now.Add(-time.Hour)}, nil, nil); got != "expired" {
		t.Fatalf("expired status got %q", got)
	}
	if got := certificateStatusLabel(renew.Decision{Due: true, Reason: "inside renewal window", NotAfter: now.Add(time.Hour)}, nil, nil); got != "due" {
		t.Fatalf("due status got %q", got)
	}
	if got := certificateStatusLabel(renew.Decision{NotAfter: now.Add(time.Hour)}, nil, nil); got != "valid" {
		t.Fatalf("valid status got %q", got)
	}

	if got := orphanedCertStatus(nil); got != "missing" {
		t.Fatalf("orphaned nil got %q", got)
	}
	if got := orphanedCertStatus(&storage.CertMeta{RevokedAt: &revokedAt, NotAfter: now.Add(time.Hour)}); got != "revoked" {
		t.Fatalf("orphaned revoked got %q", got)
	}
	if got := orphanedCertStatus(&storage.CertMeta{NotAfter: now.Add(-time.Hour)}); got != "expired" {
		t.Fatalf("orphaned expired got %q", got)
	}
	if got := orphanedCertStatus(&storage.CertMeta{NotAfter: now.Add(time.Hour)}); got != "valid" {
		t.Fatalf("orphaned valid got %q", got)
	}

	cfg := &config.Config{CAs: []*config.CA{{Name: "dev", Type: "local"}}}
	if got := issuerSummary(cfg, &config.Certificate{Name: "local", CA: "dev"}, nil); got != "local:dev" {
		t.Fatalf("local issuer got %q", got)
	}
	if got := orphanedIssuerSummary(&storage.CertMeta{IssuerType: "imported"}); got != "imported" {
		t.Fatalf("imported orphan issuer got %q", got)
	}
	if got := formatInstant(time.Time{}); got != "-" {
		t.Fatalf("zero instant got %q", got)
	}
	if got := formatRenewAt(renew.Decision{}, time.Hour); got != "now" {
		t.Fatalf("zero renew-at got %q", got)
	}
	if got, err := randomJitter(0); err != nil || got != 0 {
		t.Fatalf("zero randomJitter got %s err=%v", got, err)
	}
	if got, err := randomJitter(time.Millisecond); err != nil || got < 0 || got > time.Millisecond {
		t.Fatalf("randomJitter got %s err=%v", got, err)
	}
	serial := "1234"
	retryAfter := now.Add(time.Hour)
	if !ariFresh(&storage.CertARI{Serial: serial, RetryAfter: &retryAfter}, serial, now) {
		t.Fatal("ariFresh returned false for fresh matching ARI")
	}
	if ariFresh(&storage.CertARI{Serial: "other", RetryAfter: &retryAfter}, serial, now) {
		t.Fatal("ariFresh returned true for mismatched serial")
	}
	if d := renew.ShouldRenew(cfg, &config.Certificate{Name: "local", CA: "dev"}, storage.New(t.TempDir()), now); !d.Due || d.Reason == "" {
		t.Fatalf("local ShouldRenew got %#v", d)
	}

	pl := plan.Plan{Actions: []plan.Action{{Subject: "certificate example.com", Verb: "issue"}}}
	if !planNeedsConfirmation(pl) {
		t.Fatal("certificate issue plan should need confirmation")
	}
	if planNeedsConfirmation(plan.Plan{Actions: []plan.Action{{Subject: "deploy web", Verb: "update"}}}) {
		t.Fatal("deploy-only plan should not need confirmation")
	}
	if !planNeedsConfirmation(plan.Plan{Actions: []plan.Action{{Subject: "tlsa example.com", Verb: "reconcile"}}}) {
		t.Fatal("TLSA reconcile plan should need confirmation")
	}
}

func TestConfirmationRejectsNonTTY(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ok, err := confirmYesNo(f, io.Discard, "confirm? ")
	if err == nil || ok {
		t.Fatalf("confirmYesNo got ok=%v err=%v, want non-tty error", ok, err)
	}
	ok, err = confirmApply(f, io.Discard)
	if err == nil || ok {
		t.Fatalf("confirmApply got ok=%v err=%v, want non-tty error", ok, err)
	}
}

func localConfigPaths(t *testing.T) *paths.Paths {
	t.Helper()
	dir := t.TempDir()
	deployDir := filepath.Join(dir, "deploy")
	if err := os.MkdirAll(deployDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "gibcert.scfg")
	cfg := fmt.Sprintf(`
ca dev {
  type local
  common-name "gibcert dev CA"
}
certificate example.com {
  ca dev
  names example.com www.example.com
  deploy local {
    fullchain %s
    key %s
  }
}`, filepath.Join(deployDir, "fullchain.pem"), filepath.Join(deployDir, "privkey.pem"))
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return &paths.Paths{Config: cfgPath, State: filepath.Join(dir, "state")}
}

func completionConfigPaths(t *testing.T) *paths.Paths {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gibcert.scfg")
	cfg := `
ca letsencrypt {
  type acme
  directory https://ca.example/directory
}
ca dev {
  type local
}
account custom {
  ca letsencrypt
  email admin@example.com
}
certificate configured.example {
  account custom
  names configured.example
}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return &paths.Paths{Config: cfgPath, State: filepath.Join(dir, "state")}
}

func captureCommand(t *testing.T, fn func() int) (stdout, stderr string, code int) {
	t.Helper()
	oldStdout, oldStderr := os.Stdout, os.Stderr
	oldLog := cliLog
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outW, errW
	logger, err := logging.New(logging.Options{Format: "text", Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	cliLog = logger
	defer func() {
		cliLog = oldLog
		os.Stdout, os.Stderr = oldStdout, oldStderr
	}()

	code = fn()
	_ = logger.Close()
	_ = outW.Close()
	_ = errW.Close()
	outBytes, err := io.ReadAll(outR)
	if err != nil {
		t.Fatal(err)
	}
	errBytes, err := io.ReadAll(errR)
	if err != nil {
		t.Fatal(err)
	}
	_ = outR.Close()
	_ = errR.Close()
	return string(outBytes), string(errBytes), code
}

func TestApplyReconcilesCertificateIdentity(t *testing.T) {
	p := localConfigPaths(t)
	store := storage.New(p.State)
	writeConfig := func(ca string, names string) {
		t.Helper()
		src := fmt.Sprintf(`
ca dev {
  type local
  common-name "dev CA"
}
ca other {
  type local
  common-name "other CA"
}
certificate example.com {
  ca %s
  names %s
}`, ca, names)
		if err := os.WriteFile(p.Config, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	apply := func() {
		t.Helper()
		if out, errOut, code := captureCommand(t, func() int { return cmdApply(p, []string{"--yes"}) }); code != 0 {
			t.Fatalf("apply code=%d stdout=%q stderr=%q", code, out, errOut)
		}
	}
	writeConfig("dev", "example.com www.example.com")
	apply()
	for _, tc := range []struct {
		name       string
		ca         string
		names      string
		wantNames  []string
		wantChange bool
	}{
		{"reordered names", "dev", "www.example.com example.com", []string{"example.com", "www.example.com"}, false},
		{"added name", "dev", "example.com www.example.com api.example.com", []string{"example.com", "www.example.com", "api.example.com"}, true},
		{"removed name", "dev", "example.com api.example.com", []string{"example.com", "api.example.com"}, true},
		{"changed local CA", "other", "example.com api.example.com", []string{"example.com", "api.example.com"}, true},
		{"unchanged issuer", "other", "api.example.com example.com", []string{"example.com", "api.example.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := renew.LoadLeaf(&config.Certificate{Name: "example.com"}, store)
			if err != nil {
				t.Fatal(err)
			}
			writeConfig(tc.ca, tc.names)
			cfg, err := loadCfg(p)
			if err != nil {
				t.Fatal(err)
			}
			pl, err := plan.Compute(cfg, store, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			replacesLeaf := false
			for _, action := range pl.Actions {
				if action.Subject == "certificate example.com" {
					replacesLeaf = true
				}
			}
			if replacesLeaf != tc.wantChange {
				t.Fatalf("plans replacement=%v, want %v", replacesLeaf, tc.wantChange)
			}
			apply()
			after, err := renew.LoadLeaf(cfg.Certificates[0], store)
			if err != nil {
				t.Fatal(err)
			}
			if changed := before.SerialNumber.Cmp(after.SerialNumber) != 0; changed != tc.wantChange {
				t.Fatalf("leaf replaced=%v, want %v", changed, tc.wantChange)
			}
			if len(after.DNSNames) != len(tc.wantNames) {
				t.Fatalf("leaf names=%v, want %v", after.DNSNames, tc.wantNames)
			}
			for _, want := range tc.wantNames {
				found := false
				for _, name := range after.DNSNames {
					found = found || name == want
				}
				if !found {
					t.Fatalf("leaf missing %s: %v", want, after.DNSNames)
				}
			}
			if after.Issuer.CommonName != tc.ca+" CA" {
				t.Fatalf("leaf issuer=%s, want %s CA", after.Issuer.CommonName, tc.ca)
			}
			pl, err = plan.Compute(cfg, store, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if !pl.Empty() {
				t.Fatalf("replacement did not converge: %#v", pl.Actions)
			}
		})
	}
}

func TestRenewReconcilesCurrentDeployments(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("hook commands use a Unix shell")
	}
	for _, failure := range []string{"write failure", "after hook failure", "destination drift"} {
		t.Run(failure, func(t *testing.T) {
			p := localConfigPaths(t)
			root := filepath.Dir(p.Config)
			fault := filepath.Join(root, "fault")
			hooks := filepath.Join(root, "hooks")
			reloads := filepath.Join(root, "reloads")
			after := fmt.Sprintf(`if test -f %q; then exit 23; fi; printf '%%s:%%s;' "$GIBCERT_CERT" "$GIBCERT_EVENT" >> %q`, fault, hooks)
			reload := fmt.Sprintf(`printf '%%s;' "$GIBCERT_CHANGED_CERTS" >> %q`, reloads)
			var src strings.Builder
			src.WriteString("ca dev {\n  type local\n}\n")
			for _, name := range []string{"a", "b"} {
				dir := filepath.Join(root, "deploy", name)
				fmt.Fprintf(&src, "certificate %s {\n  ca dev\n  names %s.example\n  deploy local {\n    fullchain %s\n    key %s\n    after %q\n  }\n  reload %q\n}\n",
					name, name, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"), after, reload)
			}
			if err := os.WriteFile(p.Config, []byte(src.String()), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadCfg(p)
			if err != nil {
				t.Fatal(err)
			}
			store := storage.New(p.State)
			type material struct{ leaf, key []byte }
			canonical := make(map[string]material)
			if failure == "after hook failure" {
				if err := os.WriteFile(fault, []byte("fail"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, cert := range cfg.Certificates {
				if out, errOut, code := captureCommand(t, func() int { return cmdIssue(p, []string{cert.Name}) }); code != 0 {
					t.Fatalf("issue: code=%d stdout=%q stderr=%q", code, out, errOut)
				}
				paths := store.CertPaths(cert.Name)
				leaf, err := os.ReadFile(paths.Cert)
				if err != nil {
					t.Fatal(err)
				}
				key, err := os.ReadFile(paths.Key)
				if err != nil {
					t.Fatal(err)
				}
				canonical[cert.Name] = material{leaf, key}
				if decision := renew.ShouldRenew(cfg, cert, store, time.Now()); decision.Due {
					t.Fatalf("fixture is due, not a pending-only deploy: %#v", decision)
				}
				d := cert.Deploys[0]
				if failure == "write failure" {
					if err := os.MkdirAll(d.Key, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if failure != "after hook failure" {
					wantCode := 1
					if failure == "destination drift" {
						wantCode = 0
					}
					if out, errOut, code := captureCommand(t, func() int { return cmdDeploy(p, []string{cert.Name}) }); code != wantCode {
						t.Fatalf("initial deploy: code=%d want=%d stdout=%q stderr=%q", code, wantCode, out, errOut)
					}
				}
				switch failure {
				case "write failure":
					if err := os.Remove(d.Key); err != nil {
						t.Fatal(err)
					}
				case "destination drift":
					for _, path := range []string{d.Fullchain, d.Key} {
						if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.Chmod(d.Key, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			if failure == "after hook failure" {
				// The first scheduled run installs the files before the after
				// hook fails, so the reload still runs for that material.
				if out, errOut, code := captureCommand(t, func() int { return cmdRenew(p, []string{"--no-jitter", "--verbose"}) }); code != 1 {
					t.Fatalf("renew with failing after hook: code=%d stdout=%q stderr=%q", code, out, errOut)
				}
				if reloadLog, err := os.ReadFile(reloads); err != nil || string(reloadLog) != "a,b;" {
					t.Fatalf("reloads after failed after hook = %q, %v; want %q", reloadLog, err, "a,b;")
				}
				if err := os.Remove(fault); err != nil {
					t.Fatal(err)
				}
			}
			for _, log := range []string{hooks, reloads} {
				if err := os.WriteFile(log, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			runRenew := func() {
				t.Helper()
				if out, errOut, code := captureCommand(t, func() int { return cmdRenew(p, []string{"--no-jitter", "--verbose"}) }); code != 0 {
					t.Fatalf("renew: code=%d stdout=%q stderr=%q", code, out, errOut)
				}
			}
			runRenew()
			for _, cert := range cfg.Certificates {
				paths := store.CertPaths(cert.Name)
				leaf, err := os.ReadFile(paths.Cert)
				if err != nil {
					t.Fatal(err)
				}
				key, err := os.ReadFile(paths.Key)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(leaf, canonical[cert.Name].leaf) || !bytes.Equal(key, canonical[cert.Name].key) {
					t.Fatalf("%s was reissued while retrying deployment", cert.Name)
				}
				d := cert.Deploys[0]
				fullchain, err := os.ReadFile(d.Fullchain)
				if err != nil {
					t.Fatal(err)
				}
				deployedKey, err := os.ReadFile(d.Key)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tls.X509KeyPair(fullchain, deployedKey); err != nil {
					t.Fatalf("%s deployed an invalid cert/key pair: %v", cert.Name, err)
				}
				// A drifted 0644 key keeps its group access but loses other
				// access.
				wantMode := os.FileMode(0o600)
				if failure == "destination drift" {
					wantMode = 0o640
				}
				info, err := os.Stat(d.Key)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != wantMode {
					t.Fatalf("%s private-key mode = %v, want %v", cert.Name, info.Mode().Perm(), wantMode)
				}
			}
			hookLog, err := os.ReadFile(hooks)
			if err != nil || string(hookLog) != "a:after-deploy;b:after-deploy;" {
				t.Fatalf("pending success hooks = %q, %v", hookLog, err)
			}
			reloadLog, err := os.ReadFile(reloads)
			wantReload := "a,b;"
			if failure == "after hook failure" {
				// The failed run installed the files and already reloaded for
				// them; the retry only reruns the per-target hook.
				wantReload = ""
			}
			if err != nil || string(reloadLog) != wantReload {
				t.Fatalf("coalesced reloads = %q, %v; want %q", reloadLog, err, wantReload)
			}
			pl, err := plan.Compute(cfg, store, time.Now())
			if err != nil || !pl.Empty() {
				t.Fatalf("pending deployment did not converge: %#v, %v", pl, err)
			}
			runRenew()
			againHooks, err := os.ReadFile(hooks)
			if err != nil || !bytes.Equal(againHooks, hookLog) {
				t.Fatalf("no-op renewal repeated hooks: %q, %v", againHooks, err)
			}
			againReloads, err := os.ReadFile(reloads)
			if err != nil || !bytes.Equal(againReloads, reloadLog) {
				t.Fatalf("no-op renewal repeated reloads: %q, %v", againReloads, err)
			}
		})
	}
}

// A required certificate that is still valid satisfies its dependents even
// when renew fails to deploy it, so a due dependent is still issued.
func TestRenewIssuesDueDependentOfValidCertificateWithFailedDeploy(t *testing.T) {
	dir := t.TempDir()
	deployKey := filepath.Join(dir, "deploy", "a", "privkey.pem")
	src := fmt.Sprintf(`
ca dev {
  type local
}
certificate a {
  ca dev
  names a.example
  deploy local {
    fullchain %s
    key %s
  }
}
certificate b {
  ca dev
  names b.example
  requires a
}
`, filepath.Join(dir, "deploy", "a", "fullchain.pem"), deployKey)
	p := &paths.Paths{Config: filepath.Join(dir, "gibcert.scfg"), State: filepath.Join(dir, "state")}
	if err := os.WriteFile(p.Config, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := captureCommand(t, func() int { return cmdIssue(p, []string{"a"}) }); code != 0 {
		t.Fatalf("issue a: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	// A directory at the key path makes every deploy of a fail.
	if err := os.MkdirAll(deployKey, 0o755); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := captureCommand(t, func() int { return cmdRenew(p, []string{"--no-jitter", "--verbose"}) })
	if code != 1 || !strings.Contains(errOut, "a: deploy") {
		t.Fatalf("renew got code=%d stdout=%q stderr=%q; want exit 1 reporting the deploy failure", code, out, errOut)
	}
	if strings.Contains(out, "skipped") {
		t.Fatalf("renew gated the dependent of a valid certificate: %q", out)
	}
	if _, err := os.Stat(storage.New(p.State).CertPaths("b").Cert); err != nil {
		t.Fatalf("due dependent b was not issued: %v", err)
	}
}

func TestCheckNoPreflight(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gibcert.scfg")
	missingWebroot := filepath.Join(dir, "does-not-exist")
	src := fmt.Sprintf(`
account le {
  ca letsencrypt
  email admin@example.com
}
certificate example.com {
  account le
  names example.com
  challenge http-01 {
    webroot %s
  }
  deploy nginx {
    fullchain /etc/nginx/tls/example.com/fullchain.pem
    key /etc/nginx/tls/example.com/privkey.pem
    owner root
    group nginx
    mode 0640
  }
}
`, missingWebroot)
	if err := os.WriteFile(cfgPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: cfgPath, State: filepath.Join(dir, "state")}

	// Full check fails because webroot does not exist (and non-root owner/group).
	if _, errOut, code := captureCommand(t, func() int { return cmdCheck(p, nil) }); code != 1 || !strings.Contains(errOut, "webroot") {
		t.Fatalf("cmdCheck got code=%d stderr=%q, want exit 1 with webroot error", code, errOut)
	}

	// --no-preflight skips host checks and validates config cleanly.
	out, errOut, code := captureCommand(t, func() int { return cmdCheck(p, []string{"--no-preflight"}) })
	if code != 0 || !strings.Contains(out, "ok: 1 account(s), 0 provider(s), 1 certificate(s)") {
		t.Fatalf("cmdCheck --no-preflight got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Invalid listen syntax is still rejected even with --no-preflight.
	badListen := `
certificate bad.example {
  ca letsencrypt
  names bad.example
  challenge tls-alpn-01 {
    listen not-a-host-port
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(badListen), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := captureCommand(t, func() int { return cmdCheck(p, []string{"--no-preflight"}) }); code != 1 || !strings.Contains(errOut, "listen") {
		t.Fatalf("cmdCheck --no-preflight invalid listen got code=%d stderr=%q", code, errOut)
	}
}
