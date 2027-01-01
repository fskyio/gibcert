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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	gibcertBin        string
	gibcertReceiveBin string
	repoRoot          string
)

func TestMain(m *testing.M) {
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "integration TestMain: getwd: %v\n", err)
		os.Exit(1)
	}
	repoRoot = filepath.Clean(filepath.Join(cwd, "..", ".."))

	binDir, err := os.MkdirTemp("", "gibcert-integration-bins-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "integration TestMain: mkdtemp: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(binDir)

	gibcertBin = filepath.Join(binDir, "gibcert")
	gibcertReceiveBin = filepath.Join(binDir, "gibcert-receive")

	for _, target := range []struct {
		out string
		pkg string
	}{
		{gibcertBin, "./cmd/gibcert"},
		{gibcertReceiveBin, "./cmd/gibcert-receive"},
	} {
		cmd := exec.Command("go", "build", "-o", target.out, target.pkg)
		cmd.Dir = repoRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "integration TestMain: build %s: %v\n%s\n", target.pkg, err, out)
			os.Exit(1)
		}
	}

	os.Exit(m.Run())
}

func requireBin(t *testing.T, name string) string {
	t.Helper()
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/local/sbin", "/usr/sbin", "/sbin"} {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	t.Fatalf("required integration binary %q not found in PATH or /usr/sbin (run inside `nix develop .#integration` or the integration container)", name)
	return ""
}

func mergedEnv(extra map[string]string) []string {
	env := os.Environ()
	if len(extra) == 0 {
		return env
	}
	out := make([]string, 0, len(env)+len(extra))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if _, override := extra[k]; override {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}

func runCmd(t *testing.T, bin string, env map[string]string, dir string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = mergedEnv(env)
	if dir != "" {
		cmd.Dir = dir
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func runGibcert(t *testing.T, env map[string]string, args ...string) (string, error) {
	t.Helper()
	return runCmd(t, gibcertBin, env, "", args...)
}

func runGibcertSplit(t *testing.T, env map[string]string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, gibcertBin, args...)
	cmd.Env = mergedEnv(env)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func mustGibcert(t *testing.T, env map[string]string, args ...string) string {
	t.Helper()
	out, err := runGibcert(t, env, args...)
	if err != nil {
		t.Fatalf("gibcert %s failed: %v\noutput:\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func freeDNSPort(t *testing.T) int {
	t.Helper()
	for range 50 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		_ = pc.Close()
		if err != nil {
			continue
		}
		_ = ln.Close()
		return port
	}
	t.Fatal("failed to allocate free TCP+UDP port on 127.0.0.1")
	return 0
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startDaemon(t *testing.T, name, bin string, env map[string]string, args ...string) (*exec.Cmd, *syncBuffer) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = mergedEnv(env)
	logs := &syncBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		if t.Failed() {
			t.Logf("--- %s logs ---\n%s", name, logs.String())
		}
	})
	return cmd, logs
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if err := fn(); err == nil {
			return
		} else {
			lastErr = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s: %v", desc, lastErr)
}

// generateLocalTLS creates a throwaway CA and leaf certificate valid for
// 127.0.0.1, ::1, and localhost so Pebble and clients verify TLS normally.
// If GIBCERT_TEST_TLS_CA, GIBCERT_TEST_TLS_CERT, and GIBCERT_TEST_TLS_KEY are
// all set (for disposable environments whose libcurl-gnutls ignores
// SSL_CERT_FILE, such as the integration container and CI), those files are
// reused instead.
func generateLocalTLS(t *testing.T, dir string) (caPath, certPath, keyPath string, caPool *x509.CertPool) {
	t.Helper()
	if envCA, envCert, envKey := os.Getenv("GIBCERT_TEST_TLS_CA"), os.Getenv("GIBCERT_TEST_TLS_CERT"), os.Getenv("GIBCERT_TEST_TLS_KEY"); envCA != "" && envCert != "" && envKey != "" {
		rawCA, err := os.ReadFile(envCA)
		if err != nil {
			t.Fatalf("read GIBCERT_TEST_TLS_CA %s: %v", envCA, err)
		}
		caPool = x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(rawCA) {
			t.Fatalf("parse GIBCERT_TEST_TLS_CA %s failed", envCA)
		}
		return envCA, envCert, envKey, caPool
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gibcert-integration-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})

	caPath = filepath.Join(dir, "ca.pem")
	certPath = filepath.Join(dir, "server.pem")
	keyPath = filepath.Join(dir, "server.key")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, leafPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, leafKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	caPool = x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	return caPath, certPath, keyPath, caPool
}

type pebbleOptions struct {
	DNSServer       string
	HTTPPort        int
	TLSPort         int
	AlwaysValid     bool
	EABRequired     bool
	EABKeys         map[string]string // kid -> raw HMAC secret (base64url encoded in config)
	DomainBlocklist []string          // identifiers Pebble refuses to order
	Strict          bool
	AlternateRoots  int // chains Pebble offers besides the default one
}

type pebbleInstance struct {
	DirectoryURL string
	MgmtURL      string
	CACertPath   string
	HTTPPort     int
	TLSPort      int
	HTTPClient   *http.Client
	Logs         *syncBuffer
}

func (p *pebbleInstance) Env() map[string]string {
	return map[string]string{
		"SSL_CERT_FILE": p.CACertPath,
	}
}

func (p *pebbleInstance) RootCertPool(t *testing.T) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(p.Root(t, 0))
	return pool
}

// Root returns the root certificate of the default chain, or with i > 0 that of
// an alternate one.
func (p *pebbleInstance) Root(t *testing.T, i int) *x509.Certificate {
	t.Helper()
	resp, err := p.HTTPClient.Get(fmt.Sprintf("%s/roots/%d", p.MgmtURL, i))
	if err != nil {
		t.Fatalf("fetch Pebble root cert: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch Pebble root cert: status %s", resp.Status)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read Pebble root cert: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("parse Pebble root PEM failed")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse Pebble root cert: %v", err)
	}
	return root
}

func startPebble(t *testing.T, opts pebbleOptions) *pebbleInstance {
	t.Helper()
	pebbleBin := requireBin(t, "pebble")
	dir := t.TempDir()
	caPath, certPath, keyPath, caPool := generateLocalTLS(t, dir)

	dirPort := freeTCPPort(t)
	mgmtPort := freeTCPPort(t)
	httpPort := opts.HTTPPort
	if httpPort == 0 {
		httpPort = freeTCPPort(t)
	}
	tlsPort := opts.TLSPort
	if tlsPort == 0 {
		tlsPort = freeTCPPort(t)
	}

	macKeys := map[string]string{}
	for kid, rawSecret := range opts.EABKeys {
		macKeys[kid] = base64.RawURLEncoding.EncodeToString([]byte(rawSecret))
	}

	cfg := map[string]any{
		"pebble": map[string]any{
			"listenAddress":                  fmt.Sprintf("127.0.0.1:%d", dirPort),
			"managementListenAddress":        fmt.Sprintf("127.0.0.1:%d", mgmtPort),
			"certificate":                    certPath,
			"privateKey":                     keyPath,
			"httpPort":                       httpPort,
			"tlsPort":                        tlsPort,
			"ocspResponderURL":               "",
			"externalAccountBindingRequired": opts.EABRequired,
			"externalAccountMACKeys":         macKeys,
			"domainBlocklist":                opts.DomainBlocklist,
			"retryAfter":                     map[string]int{"authz": 1, "order": 1},
			"profiles": map[string]any{
				"default": map[string]any{
					"description":    "default profile",
					"validityPeriod": 7776000,
				},
				"shortlived": map[string]any{
					"description":    "short-lived profile",
					"validityPeriod": 518400,
				},
			},
		},
	}
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "pebble-config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"PEBBLE_VA_NOSLEEP": "1",
	}
	if opts.AlwaysValid {
		env["PEBBLE_VA_ALWAYS_VALID"] = "1"
	}

	if opts.AlternateRoots > 0 {
		env["PEBBLE_ALTERNATE_ROOTS"] = strconv.Itoa(opts.AlternateRoots)
	}

	args := []string{"-config", cfgPath}
	if opts.DNSServer != "" {
		args = append(args, "-dnsserver", opts.DNSServer)
	}
	if opts.Strict {
		args = append(args, "-strict")
	}

	_, logs := startDaemon(t, "pebble", pebbleBin, env, args...)

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}
	inst := &pebbleInstance{
		DirectoryURL: fmt.Sprintf("https://127.0.0.1:%d/dir", dirPort),
		MgmtURL:      fmt.Sprintf("https://127.0.0.1:%d", mgmtPort),
		CACertPath:   caPath,
		HTTPPort:     httpPort,
		TLSPort:      tlsPort,
		HTTPClient:   httpClient,
		Logs:         logs,
	}

	waitUntil(t, 15*time.Second, "pebble directory", func() error {
		resp, err := httpClient.Get(inst.DirectoryURL)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %s", resp.Status)
		}
		return nil
	})
	return inst
}

type challTestSrvInstance struct {
	DNSAddr string
	MgmtURL string
	Logs    *syncBuffer
}

func startChallTestSrv(t *testing.T) *challTestSrvInstance {
	t.Helper()
	bin := requireBin(t, "pebble-challtestsrv")
	dnsPort := freeDNSPort(t)
	mgmtPort := freeTCPPort(t)
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	mgmtAddr := fmt.Sprintf("127.0.0.1:%d", mgmtPort)

	_, logs := startDaemon(t, "pebble-challtestsrv", bin, nil,
		"-http01", "",
		"-https01", "",
		"-tlsalpn01", "",
		"-doh", "",
		"-dnsserver", dnsAddr,
		"-management", mgmtAddr,
		"-defaultIPv4", "127.0.0.1",
		"-defaultIPv6", "",
	)

	inst := &challTestSrvInstance{
		DNSAddr: dnsAddr,
		MgmtURL: "http://" + mgmtAddr,
		Logs:    logs,
	}
	waitUntil(t, 10*time.Second, "pebble-challtestsrv", func() error {
		conn, err := net.DialTimeout("tcp", mgmtAddr, 500*time.Millisecond)
		if err != nil {
			return err
		}
		_ = conn.Close()
		return nil
	})
	return inst
}

type zoneSpec struct {
	Name    string   // e.g. "example.test."
	Records []string // zone file lines appended after SOA/NS/A
}

// rfc2136Instance is an authoritative server accepting TSIG-signed updates.
type rfc2136Instance struct {
	Addr        string // "127.0.0.1:<port>"
	Host        string
	Port        int
	ServerField string // "127.0.0.1 <port>" for rfc2136/nsupdate server directive
	KeyName     string
	Secret      string
	BINDKeyFile string
	KnotKeyFile string
	Logs        *syncBuffer
}

func shortTempDir(t *testing.T, prefix string) string {
	t.Helper()
	// Use /tmp when available so Unix domain socket paths (knot.sock,
	// pdns.controlsocket) stay well below the 108-byte sun_path limit.
	base := ""
	if info, err := os.Stat("/tmp"); err == nil && info.IsDir() {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, prefix+"-*")
	if err != nil {
		t.Fatalf("shortTempDir(%s): %v", prefix, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startKnot(t *testing.T, zones ...zoneSpec) *rfc2136Instance {
	t.Helper()
	return startKnotForwarding(t, 0, zones...)
}

// startKnotForwarding is startKnot with queries for names outside its zones
// proxied to the DNS server on 127.0.0.1:fallbackPort (0 disables), so one
// resolver address can cover zones split across two authoritative servers.
func startKnotForwarding(t *testing.T, fallbackPort int, zones ...zoneSpec) *rfc2136Instance {
	t.Helper()
	knotdBin := requireBin(t, "knotd")
	if len(zones) == 0 {
		zones = []zoneSpec{{Name: "example.test."}}
	}

	dir := t.TempDir()
	runDir := shortTempDir(t, "knot")
	dbDir := filepath.Join(dir, "db")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}

	inst := newRFC2136Instance(t, dir)
	var conf strings.Builder
	fmt.Fprintf(&conf, "server:\n    rundir: %q\n    listen: 127.0.0.1@%d\n", runDir, inst.Port)
	fmt.Fprintf(&conf, "database:\n    storage: %q\n", dbDir)
	fmt.Fprintf(&conf, "key:\n  - id: %s\n    algorithm: hmac-sha256\n    secret: %s\n", inst.KeyName, inst.Secret)
	fmt.Fprintf(&conf, "acl:\n  - id: update_acl\n    key: %s\n    action: update\n", inst.KeyName)
	if fallbackPort != 0 {
		fmt.Fprintf(&conf, "remote:\n  - id: fallback\n    address: 127.0.0.1@%d\n", fallbackPort)
		conf.WriteString("mod-dnsproxy:\n  - id: fallback\n    remote: fallback\n    fallback: on\n")
	}
	fmt.Fprintf(&conf, "template:\n  - id: default\n    storage: %q\n    zonefile-sync: 0\n    zonefile-load: whole\n", dir)
	if fallbackPort != 0 {
		conf.WriteString("    global-module: mod-dnsproxy/fallback\n")
	}
	conf.WriteString("zone:\n")

	for _, z := range zones {
		zoneName, fileName := writeZoneFile(t, dir, z)
		fmt.Fprintf(&conf, "  - domain: %s\n    file: %s\n    acl: update_acl\n", zoneName, fileName)
	}

	confPath := writeFile(t, filepath.Join(dir, "knot.conf"), conf.String())
	_, inst.Logs = startDaemon(t, "knotd", knotdBin, nil, "-c", confPath)
	inst.waitForZone(t, "knotd", zones[0].Name)
	return inst
}

// startNamed runs BIND named as a primary for zones, accepting updates signed
// with the instance's TSIG key.
func startNamed(t *testing.T, zones ...zoneSpec) *rfc2136Instance {
	t.Helper()
	namedBin := requireBin(t, "named")
	if len(zones) == 0 {
		zones = []zoneSpec{{Name: "example.test."}}
	}

	dir := t.TempDir()
	inst := newRFC2136Instance(t, dir)
	var conf strings.Builder
	fmt.Fprintf(&conf, "include %q;\n", inst.BINDKeyFile)
	fmt.Fprintf(&conf, `options {
	directory %q;
	pid-file %q;
	session-keyfile %q;
	listen-on port %d { 127.0.0.1; };
	listen-on-v6 { none; };
	recursion no;
	dnssec-validation no;
	notify no;
};
controls { };
`, dir, filepath.Join(dir, "named.pid"), filepath.Join(dir, "session.key"), inst.Port)
	for _, z := range zones {
		zoneName, fileName := writeZoneFile(t, dir, z)
		fmt.Fprintf(&conf, "zone %q {\n\ttype primary;\n\tfile %q;\n\tallow-update { key %q; };\n};\n",
			zoneName, fileName, inst.KeyName)
	}

	confPath := writeFile(t, filepath.Join(dir, "named.conf"), conf.String())
	_, inst.Logs = startDaemon(t, "named", namedBin, nil, "-g", "-n", "1", "-c", confPath)
	inst.waitForZone(t, "named", zones[0].Name)
	return inst
}

// newRFC2136Instance picks a port and writes a fresh TSIG key in both the BIND
// and the Knot key file format.
func newRFC2136Instance(t *testing.T, dir string) *rfc2136Instance {
	t.Helper()
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		t.Fatal(err)
	}
	secret := base64.StdEncoding.EncodeToString(secretBytes)
	keyName := "gibcert-tsig."
	port := freeDNSPort(t)
	return &rfc2136Instance{
		Addr:        fmt.Sprintf("127.0.0.1:%d", port),
		Host:        "127.0.0.1",
		Port:        port,
		ServerField: fmt.Sprintf("127.0.0.1 %d", port),
		KeyName:     keyName,
		Secret:      secret,
		BINDKeyFile: writeFile(t, filepath.Join(dir, "bind-tsig.key"),
			fmt.Sprintf("key %q {\n\talgorithm hmac-sha256;\n\tsecret %q;\n};\n", keyName, secret)),
		KnotKeyFile: writeFile(t, filepath.Join(dir, "knot-tsig.key"),
			fmt.Sprintf("hmac-sha256:%s:%s\n", keyName, secret)),
	}
}

// writeZoneFile writes a minimal zone file for z into dir and returns the
// fully qualified zone name and the file name.
func writeZoneFile(t *testing.T, dir string, z zoneSpec) (zoneName, fileName string) {
	t.Helper()
	zoneName = z.Name
	if !strings.HasSuffix(zoneName, ".") {
		zoneName += "."
	}
	fileName = strings.TrimSuffix(zoneName, ".") + ".zone"
	var zf strings.Builder
	fmt.Fprintf(&zf, "$ORIGIN %s\n$TTL 60\n", zoneName)
	fmt.Fprintf(&zf, "@ IN SOA ns1.%s hostmaster.%s 1 3600 600 86400 60\n", zoneName, zoneName)
	fmt.Fprintf(&zf, "@ IN NS ns1.%s\n", zoneName)
	fmt.Fprintf(&zf, "ns1 IN A 127.0.0.1\n")
	fmt.Fprintf(&zf, "@ IN A 127.0.0.1\n")
	for _, rec := range z.Records {
		zf.WriteString(rec)
		zf.WriteByte('\n')
	}
	writeFile(t, filepath.Join(dir, fileName), zf.String())
	return zoneName, fileName
}

func (i *rfc2136Instance) waitForZone(t *testing.T, server, zone string) {
	t.Helper()
	waitUntil(t, 10*time.Second, server+" SOA", func() error {
		recs, err := digShort(t, i.Host, i.Port, zone, "SOA")
		if err != nil {
			return err
		}
		if len(recs) == 0 {
			return errors.New("empty SOA response")
		}
		return nil
	})
}

type pdnsRecordSeed struct {
	Name    string // without trailing dot, e.g. "example.test"
	Type    string // e.g. "HTTPS"
	Content string
	TTL     int
}

type pdnsZoneSpec struct {
	Name    string // without trailing dot, e.g. "example.test"
	Records []pdnsRecordSeed
}

type pdnsInstance struct {
	DNSAddr string
	Host    string
	DNSPort int
	APIURL  string
	APIKey  string
	Logs    *syncBuffer
}

func findPowerDNSSchema(t *testing.T, pdnsBin string) string {
	t.Helper()
	prefix := filepath.Dir(filepath.Dir(pdnsBin))
	candidates := []string{
		filepath.Join(prefix, "share", "doc", "pdns", "schema.sqlite3.sql"),
		"/usr/share/pdns-backend-sqlite3/schema/schema.sqlite3.sql",
		"/usr/share/doc/pdns-backend-sqlite3/schema.sqlite3.sql",
		"/usr/share/doc/pdns/schema.sqlite3.sql",
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	t.Fatalf("PowerDNS SQLite3 schema not found (checked %v)", candidates)
	return ""
}

func startPowerDNS(t *testing.T, zones ...pdnsZoneSpec) *pdnsInstance {
	t.Helper()
	pdnsBin := requireBin(t, "pdns_server")
	sqliteBin := requireBin(t, "sqlite3")
	schemaPath := findPowerDNSSchema(t, pdnsBin)

	if len(zones) == 0 {
		zones = []pdnsZoneSpec{{Name: "example.test"}}
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pdns.sqlite3")
	schemaSQL, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read PowerDNS schema: %v", err)
	}

	var seed strings.Builder
	seed.Write(schemaSQL)
	seed.WriteByte('\n')
	for i, z := range zones {
		domID := i + 1
		name := strings.TrimSuffix(z.Name, ".")
		sqlStr := func(s string) string {
			return "'" + strings.ReplaceAll(s, "'", "''") + "'"
		}
		fmt.Fprintf(&seed, "INSERT INTO domains (id, name, type) VALUES (%d, %s, 'NATIVE');\n", domID, sqlStr(name))
		fmt.Fprintf(&seed, "INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (%d, %s, 'SOA', %s, 60, 0);\n",
			domID, sqlStr(name), sqlStr(fmt.Sprintf("ns1.%s hostmaster.%s 1 3600 600 86400 60", name, name)))
		fmt.Fprintf(&seed, "INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (%d, %s, 'NS', %s, 60, 0);\n",
			domID, sqlStr(name), sqlStr("ns1."+name))
		fmt.Fprintf(&seed, "INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (%d, %s, 'A', '127.0.0.1', 60, 0);\n",
			domID, sqlStr("ns1."+name))
		fmt.Fprintf(&seed, "INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (%d, %s, 'A', '127.0.0.1', 60, 0);\n",
			domID, sqlStr(name))
		for _, r := range z.Records {
			ttl := r.TTL
			if ttl <= 0 {
				ttl = 60
			}
			rname := strings.TrimSuffix(r.Name, ".")
			fmt.Fprintf(&seed, "INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (%d, %s, %s, %s, %d, 0);\n",
				domID, sqlStr(rname), sqlStr(r.Type), sqlStr(r.Content), ttl)
		}
	}

	cmd := exec.Command(sqliteBin, dbPath)
	cmd.Stdin = strings.NewReader(seed.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seed PowerDNS sqlite3 db: %v\n%s", err, out)
	}

	dnsPort := freeDNSPort(t)
	apiPort := freeTCPPort(t)
	apiKey := "gibcert-integration-pdns-key"
	cfgDir := filepath.Join(dir, "conf")
	sockDir := shortTempDir(t, "pdns")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	_, logs := startDaemon(t, "pdns_server", pdnsBin, nil,
		"--config-dir="+cfgDir,
		"--socket-dir="+sockDir,
		"--local-address=127.0.0.1",
		"--local-port="+strconv.Itoa(dnsPort),
		"--webserver=yes",
		"--webserver-address=127.0.0.1",
		"--webserver-port="+strconv.Itoa(apiPort),
		"--webserver-allow-from=127.0.0.1/32",
		"--api=yes",
		"--api-key="+apiKey,
		"--launch=gsqlite3",
		"--gsqlite3-database="+dbPath,
		"--daemon=no",
		"--guardian=no",
		"--write-pid=no",
		"--disable-syslog=yes",
		"--loglevel=4",
		"--setuid=",
		"--setgid=",
	)

	inst := &pdnsInstance{
		DNSAddr: fmt.Sprintf("127.0.0.1:%d", dnsPort),
		Host:    "127.0.0.1",
		DNSPort: dnsPort,
		APIURL:  fmt.Sprintf("http://127.0.0.1:%d", apiPort),
		APIKey:  apiKey,
		Logs:    logs,
	}

	client := &http.Client{Timeout: 2 * time.Second}
	waitUntil(t, 15*time.Second, "pdns API", func() error {
		req, _ := http.NewRequest(http.MethodGet, inst.APIURL+"/api/v1/servers/localhost/zones", nil)
		req.Header.Set("X-API-Key", apiKey)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %s", resp.Status)
		}
		return nil
	})
	firstZone := zones[0].Name
	waitUntil(t, 10*time.Second, "pdns DNS SOA", func() error {
		recs, err := digShort(t, inst.Host, inst.DNSPort, firstZone, "SOA")
		if err != nil {
			return err
		}
		if len(recs) == 0 {
			return errors.New("empty SOA")
		}
		return nil
	})
	return inst
}

func digShort(t *testing.T, host string, port int, name, qtype string) ([]string, error) {
	t.Helper()
	digBin := requireBin(t, "dig")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, digBin, "+short", "+time=2", "+tries=1", "@"+host, "-p", strconv.Itoa(port), name, qtype)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("dig %s %s: %w: %s", name, qtype, err, strings.TrimSpace(string(out)))
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

type sshdOptions struct {
	ForcedCommand  string // optional forced command in authorized_keys
	KnownHostsName string // optional filename (e.g. "known hosts" with space)
	BannerText     string // optional Banner file content
	TCPForwarding  bool   // allow forwarding, for use as a SOCKS proxy
}

type sshdInstance struct {
	Port         int
	User         string
	IdentityFile string
	KnownHosts   string
	Logs         *syncBuffer
}

func startSSHD(t *testing.T, opts sshdOptions) *sshdInstance {
	t.Helper()
	sshdBin := requireBin(t, "sshd")
	keygenBin := requireBin(t, "ssh-keygen")
	_ = requireBin(t, "ssh")

	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}

	dir := t.TempDir()
	hostKey := filepath.Join(dir, "ssh_host_ed25519_key")
	clientKey := filepath.Join(dir, "id_ed25519")
	for _, kp := range []string{hostKey, clientKey} {
		if out, err := runCmd(t, keygenBin, nil, "", "-q", "-t", "ed25519", "-N", "", "-f", kp); err != nil {
			t.Fatalf("ssh-keygen %s: %v\n%s", kp, err, out)
		}
	}

	clientPubRaw, err := os.ReadFile(clientKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	authLine := strings.TrimSpace(string(clientPubRaw))
	if opts.ForcedCommand != "" {
		escaped := strings.ReplaceAll(opts.ForcedCommand, `"`, `\"`)
		authLine = fmt.Sprintf(`restrict,command="%s" %s`, escaped, authLine)
	}
	authKeysPath := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authKeysPath, []byte(authLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	port := freeTCPPort(t)
	hostPubRaw, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	hostPubParts := strings.Fields(strings.TrimSpace(string(hostPubRaw)))
	if len(hostPubParts) < 2 {
		t.Fatalf("unexpected host public key format: %q", string(hostPubRaw))
	}
	knownName := opts.KnownHostsName
	if knownName == "" {
		knownName = "known_hosts"
	}
	knownHostsPath := filepath.Join(dir, knownName)
	knownLine := fmt.Sprintf("[127.0.0.1]:%d %s %s\n", port, hostPubParts[0], hostPubParts[1])
	if err := os.WriteFile(knownHostsPath, []byte(knownLine), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfg strings.Builder
	fmt.Fprintf(&cfg, "Port %d\n", port)
	cfg.WriteString("ListenAddress 127.0.0.1\n")
	fmt.Fprintf(&cfg, "HostKey %s\n", hostKey)
	fmt.Fprintf(&cfg, "PidFile %s\n", filepath.Join(dir, "sshd.pid"))
	fmt.Fprintf(&cfg, "AuthorizedKeysFile %s\n", authKeysPath)
	cfg.WriteString("StrictModes no\n")
	cfg.WriteString("UsePAM no\n")
	cfg.WriteString("PasswordAuthentication no\n")
	cfg.WriteString("KbdInteractiveAuthentication no\n")
	cfg.WriteString("PubkeyAuthentication yes\n")
	if opts.TCPForwarding {
		cfg.WriteString("AllowTcpForwarding yes\n")
	} else {
		cfg.WriteString("AllowTcpForwarding no\n")
	}
	cfg.WriteString("X11Forwarding no\n")
	cfg.WriteString("PrintMotd no\n")
	cfg.WriteString("Subsystem sftp internal-sftp\n")
	if os.Geteuid() == 0 {
		cfg.WriteString("PermitRootLogin prohibit-password\n")
	}
	if opts.BannerText != "" {
		bannerPath := filepath.Join(dir, "banner.txt")
		if err := os.WriteFile(bannerPath, []byte(opts.BannerText), 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&cfg, "Banner %s\n", bannerPath)
	}
	cfgPath := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(cfgPath, []byte(cfg.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	_, logs := startDaemon(t, "sshd", sshdBin, nil, "-D", "-e", "-f", cfgPath)

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitUntil(t, 10*time.Second, "sshd listen", func() error {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err != nil {
			return err
		}
		_ = conn.Close()
		return nil
	})
	return &sshdInstance{
		Port:         port,
		User:         curUser.Username,
		IdentityFile: clientKey,
		KnownHosts:   knownHostsPath,
		Logs:         logs,
	}
}

func verifyFullchainPEM(t *testing.T, fullchainPath string, wantDNSNames []string, roots *x509.CertPool) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(fullchainPath)
	if err != nil {
		t.Fatalf("read fullchain %s: %v", fullchainPath, err)
	}
	var certs []*x509.Certificate
	for len(raw) > 0 {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse cert from %s: %v", fullchainPath, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		t.Fatalf("no certificates in %s", fullchainPath)
	}
	leaf := certs[0]
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if roots != nil {
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
		}); err != nil {
			t.Fatalf("certificate chain verification failed for %s: %v", fullchainPath, err)
		}
	}
	for _, want := range wantDNSNames {
		if !slices.Contains(leaf.DNSNames, want) {
			t.Fatalf("leaf DNSNames = %v, missing %q", leaf.DNSNames, want)
		}
	}
	return leaf
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("copyDir %s -> %s: %v", src, dst, err)
	}
}
