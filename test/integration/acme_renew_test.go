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
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// setRenewalWindow overrides the ARI window Pebble reports for the leaf (the
// first certificate) of fullchainPEM.
func (p *pebbleInstance) setRenewalWindow(t *testing.T, fullchainPEM []byte, start, end time.Time) {
	t.Helper()
	block, _ := pem.Decode(fullchainPEM)
	if block == nil {
		t.Fatal("no PEM certificate to set renewal info for")
	}
	ari, err := json.Marshal(map[string]any{
		"suggestedWindow": map[string]string{
			"start": start.UTC().Format(time.RFC3339),
			"end":   end.UTC().Format(time.RFC3339),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{
		"certificate": string(pem.EncodeToMemory(block)),
		"ariResponse": string(ari),
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.HTTPClient.Post(p.MgmtURL+"/set-renewal-info/", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("set Pebble renewal info: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set Pebble renewal info: status %s", resp.Status)
	}
}

func TestPebbleRenewFollowsARIAndRedeploys(t *testing.T) {
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})
	roots := pebble.RootCertPool(t)

	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	listen := fmt.Sprintf("127.0.0.1:%d", pebble.HTTPPort)

	var cfg strings.Builder
	fmt.Fprintf(&cfg, `
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}
`, pebble.DirectoryURL)
	for _, name := range []string{"due", "steady"} {
		fmt.Fprintf(&cfg, `
certificate %[1]s {
	account pebble
	names %[1]s.example.test

	challenge http-01 {
		listen %[2]q
	}

	deploy local {
		fullchain %[3]q
		key %[4]q
		mode 0600
		after %[5]q
	}
}
`, name, listen,
			filepath.Join(work, name+"-fullchain.pem"),
			filepath.Join(work, name+"-key.pem"),
			"echo hook >> "+filepath.Join(work, name+"-hooks"))
	}
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), cfg.String())

	gibcert := func(args ...string) string {
		t.Helper()
		return mustGibcert(t, pebble.Env(), append([]string{"--config", cfgPath, "--state-dir", stateDir}, args...)...)
	}
	serial := func(name string) string {
		t.Helper()
		return verifyFullchainPEM(t, filepath.Join(work, name+"-fullchain.pem"), []string{name + ".example.test"}, roots).SerialNumber.String()
	}
	hookRuns := func(name string) int {
		t.Helper()
		return strings.Count(string(readFile(t, filepath.Join(work, name+"-hooks"))), "hook")
	}

	gibcert("apply", "--yes")
	dueBefore, steadyBefore := serial("due"), serial("steady")

	// The CA asks for early replacement of one certificate only, long before
	// its expiry-based renewal window.
	now := time.Now()
	pebble.setRenewalWindow(t, readFile(t, filepath.Join(work, "due-fullchain.pem")), now.Add(-2*time.Hour), now.Add(-time.Hour))

	out := gibcert("renew", "--no-jitter", "--verbose")
	for _, want := range []string{"ACME renewal information suggests renewal", "replacing the existing certificate (ARI)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("renew output missing %q:\n%s", want, out)
		}
	}
	dueRenewed := serial("due")
	if dueRenewed == dueBefore {
		t.Fatalf("renew did not replace the certificate inside the ARI window:\n%s", out)
	}
	if got := serial("steady"); got != steadyBefore {
		t.Fatalf("renew replaced a certificate that was not due:\n%s", out)
	}
	if due, steady := hookRuns("due"), hookRuns("steady"); due != 2 || steady != 1 {
		t.Fatalf("deploy hook runs = due:%d steady:%d, want 2 and 1", due, steady)
	}

	// The replacement has its own, future ARI window.
	gibcert("renew", "--no-jitter")
	if got := serial("due"); got != dueRenewed {
		t.Fatal("second renew replaced the freshly renewed certificate")
	}
}

// TestPebbleReconcilesProfileAndChain changes issuance settings of a valid
// certificate: a profile takes a new certificate, another chain does not.
func TestPebbleReconcilesProfileAndChain(t *testing.T) {
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr, AlternateRoots: 1})

	work := t.TempDir()
	fullchain := filepath.Join(work, "fullchain.pem")
	cfgPath := filepath.Join(work, "gibcert.scfg")
	configure := func(caSettings, certSettings string) {
		t.Helper()
		writeFile(t, cfgPath, fmt.Sprintf(`
ca pebble {
	directory %q
	%s
}

certificate web {
	ca pebble
	names web.example.test
	%s

	challenge http-01 {
		listen "127.0.0.1:%d"
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`, pebble.DirectoryURL, caSettings, certSettings, pebble.HTTPPort, fullchain, filepath.Join(work, "key.pem")))
	}
	args := func(cmd ...string) []string {
		return append([]string{"--config", cfgPath, "--state-dir", filepath.Join(work, "state")}, cmd...)
	}
	gibcert := func(cmd ...string) string {
		t.Helper()
		return mustGibcert(t, pebble.Env(), args(cmd...)...)
	}
	// deployed checks the chain and returns the leaf.
	deployed := func(root int) *x509.Certificate {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AddCert(pebble.Root(t, root))
		return verifyFullchainPEM(t, fullchain, []string{"web.example.test"}, roots)
	}
	settled := func() {
		t.Helper()
		before := readFile(t, fullchain)
		if out := gibcert("plan"); !strings.Contains(out, "no changes") {
			t.Fatalf("still planning changes:\n%s", out)
		}
		gibcert("renew", "--no-jitter")
		if !bytes.Equal(before, readFile(t, fullchain)) {
			t.Fatal("renew replaced a settled certificate")
		}
	}

	configure("", "")
	gibcert("apply", "--yes")
	first := deployed(0)
	settled()

	// The CA default profile applies to the certificate too.
	configure("profile shortlived", "")
	if out := gibcert("plan"); !strings.Contains(out, "certificate web: renew (certificate profile differs from configuration)") {
		t.Fatalf("plan after changing the profile:\n%s", out)
	}
	gibcert("renew", "--no-jitter")
	short := deployed(0)
	if short.Equal(first) || short.NotAfter.Sub(short.NotBefore) > 10*24*time.Hour {
		t.Fatalf("certificate is valid from %s to %s, want a short-lived one", short.NotBefore, short.NotAfter)
	}
	settled()

	alternate := pebble.Root(t, 1).Subject.CommonName
	configure("profile shortlived", fmt.Sprintf("preferred-chain %q", alternate))
	if out := gibcert("plan"); !strings.Contains(out, "chain web: select") || strings.Contains(out, "certificate web:") {
		t.Fatalf("plan after changing preferred-chain:\n%s", out)
	}
	gibcert("renew", "--no-jitter")
	if !deployed(1).Equal(short) {
		t.Fatal("selecting another chain replaced the certificate")
	}
	settled()

	// A chain that is not offered is an error, but the stored one still works.
	configure("profile shortlived", `preferred-chain "No Such Root"`)
	if out, err := runGibcert(t, pebble.Env(), args("renew", "--no-jitter")...); err == nil || !strings.Contains(out, "no offered chain matched") {
		t.Fatalf("renew with an unknown preferred-chain got %v:\n%s", err, out)
	}
	if !deployed(1).Equal(short) {
		t.Fatal("a failed selection changed the deployed certificate")
	}

	configure("profile shortlived", "")
	gibcert("apply", "--yes")
	if !deployed(0).Equal(short) {
		t.Fatal("returning to the default chain replaced the certificate")
	}
	settled()
}

// revocation returns the status Pebble has for a certificate, and the reason
// code of its revocation.
func (p *pebbleInstance) revocation(t *testing.T, leaf *x509.Certificate) (status string, reason int) {
	t.Helper()
	resp, err := p.HTTPClient.Get(p.MgmtURL + "/cert-status-by-serial/" + leaf.SerialNumber.Text(16))
	if err != nil {
		t.Fatalf("fetch Pebble certificate status: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		Status string
		Reason int
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("fetch Pebble certificate status: %s: %v", resp.Status, err)
	}
	return body.Status, body.Reason
}

// The key of a certificate can revoke it if the account is lost, or was never
// known because only the certificate was imported.
func TestPebbleRevokeWithCertKey(t *testing.T) {
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})
	roots := pebble.RootCertPool(t)

	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "ca pebble {\n\tdirectory %q\n}\n", pebble.DirectoryURL)
	for name, key := range map[string]string{"ecdsa": "type ecdsa", "rsa": "type rsa\n\t\tbits 2048"} {
		fmt.Fprintf(&cfg, `
certificate %[1]s {
	ca pebble
	names %[1]s.example.test
	key {
		%[2]s
		reuse
	}
	challenge http-01 {
		listen "127.0.0.1:%[3]d"
	}
}
`, name, key, pebble.HTTPPort)
	}
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), cfg.String())
	args := func(state string, args ...string) []string {
		return append([]string{"--config", cfgPath, "--state-dir", state}, args...)
	}
	stored := func(name, file string) string { return filepath.Join(stateDir, "certs", name, file) }
	mustGibcert(t, pebble.Env(), args(stateDir, "apply", "--yes")...)
	ecdsaLeaf := verifyFullchainPEM(t, stored("ecdsa", "fullchain.pem"), []string{"ecdsa.example.test"}, roots)
	rsaLeaf := verifyFullchainPEM(t, stored("rsa", "fullchain.pem"), []string{"rsa.example.test"}, roots)

	// Without its key, the account cannot revoke. The certificate still can,
	// and is replaced with a new key by a new account.
	if err := os.RemoveAll(filepath.Join(stateDir, "accounts")); err != nil {
		t.Fatal(err)
	}
	if out, err := runGibcert(t, pebble.Env(), args(stateDir, "revoke", "--yes", "ecdsa")...); err == nil || !strings.Contains(out, "gibcert revoke --cert-key ecdsa") {
		t.Fatalf("revoke without an account: %v\n%s", err, out)
	}
	oldKey := readFile(t, stored("ecdsa", "privkey.pem"))
	mustGibcert(t, pebble.Env(), args(stateDir, "revoke", "--cert-key", "--reason", "superseded", "--yes", "ecdsa")...)
	if status, reason := pebble.revocation(t, ecdsaLeaf); status != "Revoked" || reason != 4 {
		t.Fatalf("Pebble has the certificate as %s, reason %d", status, reason)
	}
	// Force re-importing the same revoked certificate must keep both revocation
	// and key retirement so renew still replaces it with a fresh key.
	mustGibcert(t, pebble.Env(), args(stateDir, "import", "pem", "--force", "--name", "ecdsa",
		"--fullchain", stored("ecdsa", "fullchain.pem"), "--key", stored("ecdsa", "privkey.pem"))...)
	mustGibcert(t, pebble.Env(), args(stateDir, "renew", "--no-jitter")...)
	if leaf := verifyFullchainPEM(t, stored("ecdsa", "fullchain.pem"), []string{"ecdsa.example.test"}, roots); leaf.SerialNumber.Cmp(ecdsaLeaf.SerialNumber) == 0 {
		t.Fatal("renew kept the revoked certificate")
	}
	if bytes.Equal(readFile(t, stored("ecdsa", "privkey.pem")), oldKey) {
		t.Fatal("the replacement reuses the key that signed the revocation")
	}

	// Imported on another machine that has neither the config nor the account.
	imported := filepath.Join(work, "imported")
	noConfig := func(args ...string) []string {
		return append([]string{"--config", filepath.Join(work, "missing.scfg"), "--state-dir", imported}, args...)
	}
	mustGibcert(t, pebble.Env(), noConfig("import", "pem", "--name", "old", "--fullchain", stored("rsa", "fullchain.pem"), "--key", stored("rsa", "privkey.pem"))...)
	if out, err := runGibcert(t, pebble.Env(), args(imported, "revoke", "--cert-key", "--ca", "pebble", "--reissue", "--yes", "old")...); err == nil || !strings.Contains(out, "not in config") {
		t.Fatalf("revoke --reissue without a configured certificate: %v\n%s", err, out)
	}
	if status, _ := pebble.revocation(t, rsaLeaf); status != "Valid" {
		t.Fatalf("Pebble has the certificate as %s after invalid --reissue", status)
	}
	if out, err := runGibcert(t, pebble.Env(), noConfig("revoke", "--cert-key", "--yes", "old")...); err == nil || !strings.Contains(out, "--directory") {
		t.Fatalf("revoke without a known CA: %v\n%s", err, out)
	}
	if status, _ := pebble.revocation(t, rsaLeaf); status != "Valid" {
		t.Fatalf("Pebble has the certificate as %s before its revocation", status)
	}
	mustGibcert(t, pebble.Env(), noConfig("revoke", "--cert-key", "--directory", pebble.DirectoryURL, "--reason", "key-compromise", "--yes", "old")...)
	if status, reason := pebble.revocation(t, rsaLeaf); status != "Revoked" || reason != 1 {
		t.Fatalf("Pebble has the certificate as %s, reason %d", status, reason)
	}
}

func TestPebbleFailoverWhenPrimaryCARefusesOrder(t *testing.T) {
	chall := startChallTestSrv(t)
	httpPort := freeTCPPort(t)
	primary := startPebble(t, pebbleOptions{
		DNSServer:       chall.DNSAddr,
		HTTPPort:        httpPort,
		DomainBlocklist: []string{"blocked.example.test"},
	})
	secondary := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr, HTTPPort: httpPort})

	work := t.TempDir()
	// Each Pebble may serve its API under a different test CA.
	bundle := writeFile(t, filepath.Join(work, "api-roots.pem"),
		string(readFile(t, primary.CACertPath))+string(readFile(t, secondary.CACertPath)))

	var cfg strings.Builder
	fmt.Fprintf(&cfg, `
ca primary {
	directory %q
}

ca secondary {
	directory %q
}

account primary {
	ca primary
	email ops@example.test
}
`, primary.DirectoryURL, secondary.DirectoryURL)
	for _, name := range []string{"blocked", "healthy"} {
		fmt.Fprintf(&cfg, `
certificate %[1]s {
	account primary
	names %[1]s.example.test

	failover {
		ca secondary
	}

	challenge http-01 {
		listen "127.0.0.1:%[2]d"
	}

	deploy local {
		fullchain %[3]q
		key %[4]q
		mode 0600
	}
}
`, name, httpPort, filepath.Join(work, name+"-fullchain.pem"), filepath.Join(work, name+"-key.pem"))
	}
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), cfg.String())

	out := mustGibcert(t, map[string]string{"SSL_CERT_FILE": bundle},
		"--config", cfgPath, "--state-dir", filepath.Join(work, "state"), "apply", "--yes")
	if !strings.Contains(out, "issued via failover ca:secondary") {
		t.Fatalf("apply did not report failover:\n%s", out)
	}
	verifyFullchainPEM(t, filepath.Join(work, "blocked-fullchain.pem"), []string{"blocked.example.test"}, secondary.RootCertPool(t))
	verifyFullchainPEM(t, filepath.Join(work, "healthy-fullchain.pem"), []string{"healthy.example.test"}, primary.RootCertPool(t))
}

func TestPebbleIssuanceThroughOpenSSHSOCKSProxy(t *testing.T) {
	sshBin := requireBin(t, "ssh")
	chall := startChallTestSrv(t)
	pebble := startPebble(t, pebbleOptions{DNSServer: chall.DNSAddr})
	sshd := startSSHD(t, sshdOptions{TCPForwarding: true})

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	proxy, _ := startDaemon(t, "ssh-socks", sshBin, nil,
		"-F", "/dev/null", "-N", "-D", proxyAddr,
		"-p", strconv.Itoa(sshd.Port),
		"-i", sshd.IdentityFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+sshd.KnownHosts,
		"-o", "ExitOnForwardFailure=yes",
		sshd.User+"@127.0.0.1",
	)
	dialProxy := func() error {
		conn, err := net.DialTimeout("tcp", proxyAddr, 500*time.Millisecond)
		if err != nil {
			return err
		}
		return conn.Close()
	}
	waitUntil(t, 10*time.Second, "ssh SOCKS proxy", dialProxy)

	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	fullchain := filepath.Join(work, "fullchain.pem")
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), fmt.Sprintf(`
ca pebble {
	directory %q
	proxy "socks5://%s"
}

account pebble {
	ca pebble
	email ops@example.test
}

certificate proxied {
	account pebble
	names proxied.example.test

	challenge http-01 {
		listen "127.0.0.1:%d"
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`, pebble.DirectoryURL, proxyAddr, pebble.HTTPPort, fullchain, filepath.Join(work, "key.pem")))

	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")
	verifyFullchainPEM(t, fullchain, []string{"proxied.example.test"}, pebble.RootCertPool(t))

	// With the proxy gone, gibcert must fail rather than connect directly.
	if err := proxy.Process.Kill(); err != nil {
		t.Fatalf("kill ssh SOCKS proxy: %v", err)
	}
	waitUntil(t, 10*time.Second, "ssh SOCKS proxy shutdown", func() error {
		if dialProxy() == nil {
			return fmt.Errorf("%s still accepting", proxyAddr)
		}
		return nil
	})
	out, err := runGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", stateDir, "issue", "proxied")
	if err == nil {
		t.Fatalf("issue succeeded without the configured proxy:\n%s", out)
	}
	if !strings.Contains(out, "proxyconnect") && !strings.Contains(out, "socks") {
		t.Fatalf("issue failed for a reason other than the proxy:\n%s", out)
	}
}

// TestAcmeclientPebbleSuite runs the Pebble tests in internal/acmeclient, which
// skip themselves unless a Pebble directory URL is provided.
func TestAcmeclientPebbleSuite(t *testing.T) {
	plain := startPebble(t, pebbleOptions{AlwaysValid: true})
	eab := startPebble(t, pebbleOptions{
		AlwaysValid: true,
		EABRequired: true,
		// Credentials hard-coded in TestPebbleEABLoadOrRegister.
		EABKeys: map[string]string{"kid-1": "abcdefghijklmnopqrstuvwxyz012345"},
	})
	out, err := runCmd(t, requireBin(t, "go"), map[string]string{
		"GIBCERT_PEBBLE_DIRECTORY_URL":     plain.DirectoryURL,
		"GIBCERT_PEBBLE_EAB_DIRECTORY_URL": eab.DirectoryURL,
	}, repoRoot, "test", "-count=1", "-v", "-run", "^TestPebble", "./internal/acmeclient")
	if err != nil {
		t.Fatalf("acmeclient Pebble tests: %v\n%s", err, out)
	}
	if strings.Contains(out, "--- SKIP") {
		t.Fatalf("acmeclient Pebble tests were skipped:\n%s", out)
	}
}
