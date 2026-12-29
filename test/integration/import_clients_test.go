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
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/storage"
)

func startWebrootServer(t *testing.T, port int, webroot string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(webroot, ".well-known", "acme-challenge"), 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("listen webroot server on :%d: %v", port, err)
	}
	srv := &http.Server{Handler: http.FileServer(http.Dir(webroot))}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// verifyImportedAndRenewed asserts that importing a real client's state yields
// a verified, linked account and certificate, that the generated config snippet
// validates, and that `gibcert issue` renews against the same Pebble account.
func verifyImportedAndRenewed(
	t *testing.T,
	pebble *pebbleInstance,
	stateDir string,
	printedConfig string,
	challengeBlock string,
	wantCertNames []string,
	wantEmail string,
) {
	t.Helper()
	store := storage.New(stateDir)
	accts, err := store.ListAccountNames()
	if err != nil {
		t.Fatalf("ListAccountNames: %v", err)
	}
	if len(accts) != 1 {
		t.Fatalf("imported accounts = %v, want 1", accts)
	}
	acctName := accts[0]
	acctBefore, err := store.LoadAccountMeta(acctName)
	if err != nil {
		t.Fatalf("LoadAccountMeta(%s): %v", acctName, err)
	}
	if acctBefore.URL == "" {
		t.Fatalf("imported account %q has empty URL after --verify: %+v", acctName, acctBefore)
	}
	if wantEmail != "" && acctBefore.Email != wantEmail {
		t.Fatalf("imported account email = %q, want %q", acctBefore.Email, wantEmail)
	}

	oldSerials := make(map[string]string, len(wantCertNames))
	for _, certName := range wantCertNames {
		cm, err := store.LoadCertMeta(certName)
		if err != nil {
			t.Fatalf("LoadCertMeta(%s): %v", certName, err)
		}
		if cm.Account != acctName {
			t.Fatalf("cert %q linked account = %q, want %q", certName, cm.Account, acctName)
		}
		if cm.SerialNumber == "" {
			t.Fatalf("cert %q missing serial number", certName)
		}
		oldSerials[certName] = cm.SerialNumber
	}

	// Build a runnable config from the exact --print-config output plus a challenge block.
	work := t.TempDir()
	cfgPath := filepath.Join(work, "gibcert.scfg")
	fullCfg := printedConfig + "\n" + challengeBlock + "\n"
	if err := os.WriteFile(cfgPath, []byte(fullCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "check")

	roots := pebble.RootCertPool(t)
	for _, certName := range wantCertNames {
		mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "issue", certName)
		cmAfter, err := store.LoadCertMeta(certName)
		if err != nil {
			t.Fatalf("LoadCertMeta(%s) after issue: %v", certName, err)
		}
		if cmAfter.SerialNumber == oldSerials[certName] {
			t.Fatalf("cert %q serial did not change after re-issuance: %s", certName, cmAfter.SerialNumber)
		}
		verifyFullchainPEM(t, store.CertPaths(certName).Fullchain, nil, roots)
	}

	acctAfter, err := store.LoadAccountMeta(acctName)
	if err != nil {
		t.Fatalf("LoadAccountMeta(%s) after issue: %v", acctName, err)
	}
	if acctAfter.URL != acctBefore.URL {
		t.Fatalf("account URL changed on re-issue: before=%q after=%q (gibcert registered a new account instead of reusing the imported one)", acctBefore.URL, acctAfter.URL)
	}
}

func TestImportRealACMEShAndRenew(t *testing.T) {
	acmeshBin := requireBin(t, "acme.sh")
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})

	work := t.TempDir()
	webroot := filepath.Join(work, "webroot")
	startWebrootServer(t, pebble.HTTPPort, webroot)

	acmeHome := filepath.Join(work, "acme-home")
	if err := os.MkdirAll(acmeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	acmeEnv := map[string]string{
		"SSL_CERT_FILE":  pebble.CACertPath,
		"CURL_CA_BUNDLE": pebble.CACertPath,
	}

	// Register an account and issue both an RSA multi-SAN cert and an ECC (_ecc) cert via real acme.sh.
	if out, err := runCmd(t, acmeshBin, acmeEnv, work,
		"--home", acmeHome,
		"--server", pebble.DirectoryURL,
		"--ca-bundle", pebble.CACertPath,
		"--register-account", "-m", "acmesh@example.test",
	); err != nil {
		t.Fatalf("acme.sh --register-account: %v\n%s", err, out)
	}
	if out, err := runCmd(t, acmeshBin, acmeEnv, work,
		"--home", acmeHome,
		"--server", pebble.DirectoryURL,
		"--ca-bundle", pebble.CACertPath,
		"--issue",
		"-d", "acmesh-rsa.example.test",
		"-d", "www.acmesh-rsa.example.test",
		"--webroot", webroot,
		"--keylength", "2048",
	); err != nil {
		t.Fatalf("acme.sh --issue RSA: %v\n%s", err, out)
	}
	if out, err := runCmd(t, acmeshBin, acmeEnv, work,
		"--home", acmeHome,
		"--server", pebble.DirectoryURL,
		"--ca-bundle", pebble.CACertPath,
		"--issue",
		"-d", "acmesh-ecc.example.test",
		"--webroot", webroot,
		"--keylength", "ec-384",
	); err != nil {
		t.Fatalf("acme.sh --issue ECC: %v\n%s", err, out)
	}

	stateDir := filepath.Join(work, "gibcert-state")
	stdout, stderr, err := runGibcertSplit(t, pebble.Env(),
		"--config", filepath.Join(work, "nonexistent.scfg"),
		"--state-dir", stateDir,
		"import", "--verify", "--print-config", acmeHome,
	)
	if err != nil {
		t.Fatalf("gibcert import acme.sh: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stderr, "acme.sh") {
		t.Fatalf("expected auto-detection of acme.sh in stderr:\n%s", stderr)
	}

	challengeBlock := fmt.Sprintf("challenge http-01 {\n\twebroot %q\n}", webroot)
	verifyImportedAndRenewed(t, pebble, stateDir, stdout, challengeBlock,
		[]string{"acmesh-rsa.example.test", "acmesh-ecc.example.test-ecc"},
		"acmesh@example.test",
	)

	// Verify real `acme.sh --deactivate-account` layout is skipped on import.
	t.Run("deactivated-account-skipped", func(t *testing.T) {
		deactHome := filepath.Join(work, "acme-deact")
		if err := os.MkdirAll(deactHome, 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := runCmd(t, acmeshBin, acmeEnv, work,
			"--home", deactHome,
			"--server", pebble.DirectoryURL,
			"--ca-bundle", pebble.CACertPath,
			"--register-account", "-m", "deact@example.test",
		); err != nil {
			t.Fatalf("acme.sh register for deactivate: %v\n%s", err, out)
		}
		if out, err := runCmd(t, acmeshBin, acmeEnv, work,
			"--home", deactHome,
			"--server", pebble.DirectoryURL,
			"--ca-bundle", pebble.CACertPath,
			"--deactivate-account",
		); err != nil {
			t.Fatalf("acme.sh --deactivate-account: %v\n%s", err, out)
		}

		// acme.sh leaves account.json on disk with status="valid" after
		// --deactivate-account; `gibcert import --verify` queries Pebble and
		// detects that the account is no longer valid at the CA.
		deactState := filepath.Join(work, "gibcert-state-deact")
		out, err := runGibcert(t, pebble.Env(),
			"--config", filepath.Join(work, "nonexistent.scfg"),
			"--state-dir", deactState,
			"import", "--verify", deactHome,
		)
		if err == nil && !strings.Contains(strings.ToLower(out), "deactivated") && !strings.Contains(strings.ToLower(out), "skipped") {
			t.Fatalf("expected deactivated account rejection/skip under --verify:\n%s", out)
		}
		accts, err := storage.New(deactState).ListAccountNames()
		if err != nil {
			t.Fatalf("ListAccountNames: %v", err)
		}
		if len(accts) != 0 {
			t.Fatalf("deactivated acme.sh account was imported: %v\noutput:\n%s", accts, out)
		}
	})
}

func TestImportRealLegoAndRenew(t *testing.T) {
	// The two major versions differ in command line and storage layout.
	for _, lego := range []struct{ bin, major string }{
		{"lego4", "4"},
		{"lego", "5"},
	} {
		t.Run("v"+lego.major, func(t *testing.T) {
			testImportLego(t, requireBin(t, lego.bin), lego.major)
		})
	}
}

func testImportLego(t *testing.T, legoBin, major string) {
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})

	work := t.TempDir()
	legoDir := filepath.Join(work, "lego")
	listenAddr := fmt.Sprintf("127.0.0.1:%d", pebble.HTTPPort)
	legoEnv := map[string]string{
		"LEGO_CA_CERTIFICATES": pebble.CACertPath,
		"SSL_CERT_FILE":        pebble.CACertPath,
	}
	legoVer, _ := runCmd(t, legoBin, nil, work, "--version")
	if !strings.Contains(legoVer, "version "+major+".") && !strings.Contains(legoVer, "version v"+major+".") {
		t.Fatalf("%s is not lego v%s: %s", legoBin, major, legoVer)
	}
	isLegoV5 := major == "5"
	var legoArgs []string
	if isLegoV5 {
		// lego v5 moved options onto the `run` subcommand and renamed --http.port to --http.address.
		legoArgs = []string{
			"run",
			"--server", pebble.DirectoryURL,
			"--path", legoDir,
			"--email", "lego@example.test",
			"--accept-tos",
			"--http",
			"--http.address", listenAddr,
			"-d", "lego.example.test",
		}
	} else {
		legoArgs = []string{
			"--server", pebble.DirectoryURL,
			"--path", legoDir,
			"--email", "lego@example.test",
			"--accept-tos",
			"--http",
			"--http.port", listenAddr,
			"-d", "lego.example.test",
			"run",
		}
	}
	if out, err := runCmd(t, legoBin, legoEnv, work, legoArgs...); err != nil {
		t.Fatalf("lego run: %v\n%s", err, out)
	}

	stateDir := filepath.Join(work, "gibcert-state")
	importArgs := []string{
		"--config", filepath.Join(work, "nonexistent.scfg"),
		"--state-dir", stateDir,
		"import", "--verify", "--print-config",
	}
	if !isLegoV5 {
		// lego v4 does not record custom CA directory URLs in account.json.
		importArgs = append(importArgs, "--directory", pebble.DirectoryURL)
	}
	importArgs = append(importArgs, legoDir)
	stdout, stderr, err := runGibcertSplit(t, pebble.Env(), importArgs...)
	if err != nil {
		t.Fatalf("gibcert import lego: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stderr, "lego") {
		t.Fatalf("expected auto-detection of lego in stderr:\n%s", stderr)
	}

	challengeBlock := fmt.Sprintf("challenge http-01 {\n\tlisten %q\n}", listenAddr)
	verifyImportedAndRenewed(t, pebble, stateDir, stdout, challengeBlock,
		[]string{"lego.example.test"},
		"lego@example.test",
	)
}

func TestImportRealDehydratedAndRenew(t *testing.T) {
	dehBin := requireBin(t, "dehydrated")
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})

	work := t.TempDir()
	webroot := filepath.Join(work, "webroot")
	startWebrootServer(t, pebble.HTTPPort, webroot)

	dehDir := filepath.Join(work, "dehydrated")
	if err := os.MkdirAll(dehDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dehCfg := fmt.Sprintf(
		"CA=%q\nBASEDIR=%q\nWELLKNOWN=%q\nCONTACT_EMAIL=%q\nCURL_OPTS=%q\n",
		pebble.DirectoryURL,
		dehDir,
		filepath.Join(webroot, ".well-known", "acme-challenge"),
		"deh@example.test",
		"--cacert "+pebble.CACertPath,
	)
	dehCfgPath := filepath.Join(dehDir, "config")
	if err := os.WriteFile(dehCfgPath, []byte(dehCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := runCmd(t, dehBin, pebble.Env(), work,
		"--config", dehCfgPath, "--register", "--accept-terms",
	); err != nil {
		t.Fatalf("dehydrated --register: %v\n%s", err, out)
	}
	if out, err := runCmd(t, dehBin, pebble.Env(), work,
		"--config", dehCfgPath, "-c", "-d", "deh.example.test",
	); err != nil {
		t.Fatalf("dehydrated -c: %v\n%s", err, out)
	}

	stateDir := filepath.Join(work, "gibcert-state")
	stdout, stderr, err := runGibcertSplit(t, pebble.Env(),
		"--config", filepath.Join(work, "nonexistent.scfg"),
		"--state-dir", stateDir,
		"import", "--verify", "--print-config", dehDir,
	)
	if err != nil {
		t.Fatalf("gibcert import dehydrated: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stderr, "dehydrated") {
		t.Fatalf("expected auto-detection of dehydrated in stderr:\n%s", stderr)
	}

	challengeBlock := fmt.Sprintf("challenge http-01 {\n\twebroot %q\n}", webroot)
	verifyImportedAndRenewed(t, pebble, stateDir, stdout, challengeBlock,
		[]string{"deh.example.test"},
		"deh@example.test",
	)
}

func TestImportRealUacmeAndRenew(t *testing.T) {
	uacmeBin := requireBin(t, "uacme")
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})

	work := t.TempDir()
	webroot := filepath.Join(work, "webroot")
	startWebrootServer(t, pebble.HTTPPort, webroot)

	uacmeDir := filepath.Join(work, "uacme")
	if err := os.MkdirAll(uacmeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	hookPath := filepath.Join(work, "uacme-hook.sh")
	hookBody := fmt.Sprintf(`#!/bin/sh
set -eu
METHOD="$1"
TYPE="$2"
TOKEN="$4"
AUTH="$5"
CHALLDIR=%q
if [ "$TYPE" != "http-01" ]; then
	exit 1
fi
case "$METHOD" in
	begin)
		printf '%%s' "$AUTH" > "$CHALLDIR/$TOKEN"
		;;
	done|failed)
		rm -f "$CHALLDIR/$TOKEN"
		;;
	*)
		exit 1
		;;
esac
`, filepath.Join(webroot, ".well-known", "acme-challenge"))
	if err := os.WriteFile(hookPath, []byte(hookBody), 0o755); err != nil {
		t.Fatal(err)
	}

	uacmeEnv := map[string]string{
		"SSL_CERT_FILE":  pebble.CACertPath,
		"CURL_CA_BUNDLE": pebble.CACertPath,
	}
	if out, err := runCmd(t, uacmeBin, uacmeEnv, work,
		"-v", "-y", "-c", uacmeDir, "-a", pebble.DirectoryURL, "new", "uacme@example.test",
	); err != nil {
		t.Fatalf("uacme new: %v\n%s", err, out)
	}
	if out, err := runCmd(t, uacmeBin, uacmeEnv, work,
		"-v", "-y", "-c", uacmeDir, "-a", pebble.DirectoryURL, "-h", hookPath, "issue", "uacme.example.test",
	); err != nil {
		t.Fatalf("uacme issue: %v\n%s", err, out)
	}

	// uacme does not record the directory URL on disk, so --directory + --verify
	// must recover the live account URL from Pebble via onlyReturnExisting.
	stateDir := filepath.Join(work, "gibcert-state")
	stdout, stderr, err := runGibcertSplit(t, pebble.Env(),
		"--config", filepath.Join(work, "nonexistent.scfg"),
		"--state-dir", stateDir,
		"import", "--directory", pebble.DirectoryURL, "--verify", "--print-config", uacmeDir,
	)
	if err != nil {
		t.Fatalf("gibcert import uacme: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stderr, "uacme") {
		t.Fatalf("expected auto-detection of uacme in stderr:\n%s", stderr)
	}

	challengeBlock := fmt.Sprintf("challenge http-01 {\n\twebroot %q\n}", webroot)
	verifyImportedAndRenewed(t, pebble, stateDir, stdout, challengeBlock,
		[]string{"uacme.example.test"},
		"uacme@example.test",
	)
}

func TestImportRealCaddyAndRenew(t *testing.T) {
	caddyBin := requireBin(t, "caddy")
	chall := startChallTestSrv(t)
	// Caddy 2.6 (Debian, Ubuntu) rejects an HTTP-date Retry-After.
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr, NoRetryAfter: true})

	work := t.TempDir()
	storageDir := filepath.Join(work, "caddy-storage")
	caddyfile := writeFile(t, filepath.Join(work, "Caddyfile"), fmt.Sprintf(`{
	admin off
	skip_install_trust
	default_bind 127.0.0.1
	http_port %d
	https_port %d
	storage file_system %q
	acme_ca %s
	acme_ca_root %q
	email caddy@example.test
}

caddy.example.test {
	respond "ok"
}
`, pebble.HTTPPort, pebble.TLSPort, storageDir, pebble.DirectoryURL, pebble.CACertPath))

	cmd, _ := startDaemon(t, "caddy", caddyBin, map[string]string{
		"HOME":            work,
		"XDG_DATA_HOME":   filepath.Join(work, "xdg-data"),
		"XDG_CONFIG_HOME": filepath.Join(work, "xdg-config"),
	}, "run", "--config", caddyfile, "--adapter", "caddyfile")

	// Caddy writes the metadata JSON last, so it marks a complete certificate.
	var metadataPath string
	waitUntil(t, 60*time.Second, "caddy certificate", func() error {
		matches, err := filepath.Glob(filepath.Join(storageDir, "certificates", "*", "caddy.example.test", "caddy.example.test.json"))
		if err != nil {
			return err
		}
		if len(matches) != 1 {
			return fmt.Errorf("certificate metadata matches = %v", matches)
		}
		metadataPath = matches[0]
		return nil
	})

	// Stop Caddy to free the HTTP-01 port for the renewal below.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("stop caddy: %v", err)
	}
	waitUntil(t, 10*time.Second, "caddy shutdown", func() error {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", pebble.HTTPPort))
		if err != nil {
			return err
		}
		return ln.Close()
	})
	webroot := filepath.Join(work, "webroot")
	startWebrootServer(t, pebble.HTTPPort, webroot)

	stateDir := filepath.Join(work, "gibcert-state")
	importArgs := []string{
		"--config", filepath.Join(work, "nonexistent.scfg"),
		"--state-dir", stateDir,
		"import", "--verify", "--print-config",
	}
	var metadata struct {
		IssuerData struct {
			CA string `json:"ca"`
		} `json:"issuer_data"`
	}
	if err := json.Unmarshal(readFile(t, metadataPath), &metadata); err != nil {
		t.Fatalf("parse %s: %v", metadataPath, err)
	}
	// Caddy 2.6 does not record the CA directory, and its storage slug cannot
	// be reversed for a CA on a custom port.
	if metadata.IssuerData.CA == "" {
		importArgs = append(importArgs, "--directory", pebble.DirectoryURL)
	}
	stdout, stderr, err := runGibcertSplit(t, pebble.Env(), append(importArgs, storageDir)...)
	if err != nil {
		t.Fatalf("gibcert import caddy: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stderr, "caddy") {
		t.Fatalf("expected auto-detection of caddy in stderr:\n%s", stderr)
	}

	challengeBlock := fmt.Sprintf("challenge http-01 {\n\twebroot %q\n}", webroot)
	verifyImportedAndRenewed(t, pebble, stateDir, stdout, challengeBlock,
		[]string{"caddy.example.test"},
		"caddy@example.test",
	)
}

func TestImportRealCertbotAndRenew(t *testing.T) {
	certbotBin := requireBin(t, "certbot")
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})

	work := t.TempDir()
	webroot := filepath.Join(work, "webroot")
	startWebrootServer(t, pebble.HTTPPort, webroot)

	cbCfg := filepath.Join(work, "cb-config")
	cbWork := filepath.Join(work, "cb-work")
	cbLogs := filepath.Join(work, "cb-logs")
	for _, d := range []string{cbCfg, cbWork, cbLogs} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cbEnv := map[string]string{
		"REQUESTS_CA_BUNDLE": pebble.CACertPath,
		"SSL_CERT_FILE":      pebble.CACertPath,
	}
	if out, err := runCmd(t, certbotBin, cbEnv, work,
		"certonly",
		"--non-interactive",
		"--agree-tos",
		"--email", "certbot@example.test",
		"--server", pebble.DirectoryURL,
		"--config-dir", cbCfg,
		"--work-dir", cbWork,
		"--logs-dir", cbLogs,
		"--webroot", "-w", webroot,
		"-d", "certbot.example.test",
	); err != nil {
		t.Fatalf("certbot certonly: %v\n%s", err, out)
	}

	stateDir := filepath.Join(work, "gibcert-state")
	stdout, stderr, err := runGibcertSplit(t, pebble.Env(),
		"--config", filepath.Join(work, "nonexistent.scfg"),
		"--state-dir", stateDir,
		"import", "--verify", "--print-config", cbCfg,
	)
	if err != nil {
		t.Fatalf("gibcert import certbot: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stderr, "certbot") {
		t.Fatalf("expected auto-detection of certbot in stderr:\n%s", stderr)
	}

	challengeBlock := fmt.Sprintf("challenge http-01 {\n\twebroot %q\n}", webroot)
	verifyImportedAndRenewed(t, pebble, stateDir, stdout, challengeBlock,
		[]string{"certbot.example.test"},
		"certbot@example.test",
	)
}
