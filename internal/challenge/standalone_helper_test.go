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

//go:build !windows && !plan9

package challenge

import (
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestStandaloneHelperProcess acts as the re-executed helper binary for tests.
func TestStandaloneHelperProcess(t *testing.T) {
	if os.Getenv("GIBCERT_TEST_STANDALONE_HELPER") != "1" {
		t.Skip("helper process")
	}
	// Strip Go's test flags before "--".
	var args []string
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	os.Exit(RunStandaloneHelper(args, os.Stdin, os.Stdout, os.Stderr))
}

func standaloneTestWrapper(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	envLog := filepath.Join(dir, "env.log")
	wrapper := filepath.Join(dir, "helper.sh")
	script := "#!/bin/sh\n" +
		"printf '%s|%s|%s' \"$CREDENTIALS_DIRECTORY\" \"$GIBCERT_TEST_SECRET_LEAK\" \"$SSH_AUTH_SOCK\" > \"" + envLog + "\"\n" +
		"GIBCERT_TEST_STANDALONE_HELPER=1 exec \"" + os.Args[0] + "\" -test.run=^TestStandaloneHelperProcess$ -- \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return wrapper, envLog
}

func TestIsolatedHTTP01StandaloneRoundTripAndEnvScrubbing(t *testing.T) {
	wrapper, envLog := standaloneTestWrapper(t)
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/gibcert.service")
	t.Setenv("GIBCERT_TEST_SECRET_LEAK", "must-not-leak")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")

	SetStandaloneHelper(wrapper)
	t.Cleanup(func() { SetStandaloneHelper("") })

	resp, err := StartHTTP01Standalone("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartHTTP01Standalone: %v", err)
	}
	iso, ok := resp.(*isolatedHTTP01)
	if !ok {
		t.Fatalf("got %T, want *isolatedHTTP01", resp)
	}
	t.Cleanup(func() { _ = iso.Shutdown(t.Context()) })

	cleanup, err := iso.Present("tok-iso", "tok-iso.thumb")
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	if got := getOnce(t, "http://"+iso.Addr()+"/.well-known/acme-challenge/tok-iso"); got != "tok-iso.thumb" {
		t.Fatalf("body = %q, want tok-iso.thumb", got)
	}
	cleanup()
	if code := getOnceStatus(t, "http://"+iso.Addr()+"/.well-known/acme-challenge/tok-iso"); code != http.StatusNotFound {
		t.Fatalf("after cleanup status = %d, want 404", code)
	}
	if err := iso.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	gotEnv, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotEnv) != "||" {
		t.Fatalf("standalone helper leaked env vars: %q", gotEnv)
	}
}

func TestIsolatedTLSALPN01StandaloneRoundTrip(t *testing.T) {
	wrapper, _ := standaloneTestWrapper(t)
	SetStandaloneHelper(wrapper)
	t.Cleanup(func() { SetStandaloneHelper("") })

	resp, err := StartTLSALPN01Standalone("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartTLSALPN01Standalone: %v", err)
	}
	iso, ok := resp.(*isolatedTLSALPN01)
	if !ok {
		t.Fatalf("got %T, want *isolatedTLSALPN01", resp)
	}
	t.Cleanup(func() { _ = iso.Shutdown() })

	cert := tlsALPNTestCertificate(t, "dns", "isolated.test")
	cleanup, err := iso.Present("isolated.test", *cert)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", iso.Addr(), &tls.Config{
		ServerName:         "isolated.test",
		NextProtos:         []string{"acme-tls/1"},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	assertTLSALPNCertificate(t, state, cert)

	cleanup()
	if c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", iso.Addr(), &tls.Config{
		ServerName:         "isolated.test",
		NextProtos:         []string{"acme-tls/1"},
		InsecureSkipVerify: true,
	}); err == nil {
		_ = c.Close()
		t.Fatal("handshake succeeded after cleanup")
	}
	if err := iso.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestIsolatedHelperExitsOnStdinEOF(t *testing.T) {
	wrapper, _ := standaloneTestWrapper(t)
	proc, err := startStandaloneProcess(wrapper, nil, "http-01", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startStandaloneProcess: %v", err)
	}
	// Simulate an abrupt parent crash by closing stdin without sending shutdown.
	_ = proc.stdin.Close()
	select {
	case err := <-proc.waitCh:
		if err != nil {
			t.Fatalf("helper exited with error on EOF: %v", err)
		}
	case <-time.After(3 * time.Second):
		_ = proc.cmd.Process.Kill()
		t.Fatal("helper did not exit promptly after stdin EOF")
	}
}

func TestIsolatedHelperStartupErrorIsReported(t *testing.T) {
	wrapper, _ := standaloneTestWrapper(t)
	SetStandaloneHelper(wrapper)
	t.Cleanup(func() { SetStandaloneHelper("") })

	_, err := StartHTTP01Standalone("127.0.0.1:not-a-port")
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("error = %v, want listen error", err)
	}
}
