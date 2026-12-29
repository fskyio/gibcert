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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// startReceiverHost runs sshd with gibcert-receive, restricted to allowDir, as
// the forced command and returns a host block named web1 for it.
func startReceiverHost(t *testing.T, allowDir string) string {
	t.Helper()
	sshd := startSSHD(t, sshdOptions{
		ForcedCommand: fmt.Sprintf("%s --allow-dir %s", gibcertReceiveBin, allowDir),
	})
	return fmt.Sprintf(`
host web1 {
	address 127.0.0.1
	port %d
	user %q
	identity-file %q
	known-hosts %q
	remote-command %q
}
`, sshd.Port, sshd.User, sshd.IdentityFile, sshd.KnownHosts, gibcertReceiveBin)
}

func TestOpenSSHRemoteECHRotation(t *testing.T) {
	work := t.TempDir()
	remote := filepath.Join(work, "remote")
	if err := os.MkdirAll(remote, 0o755); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(remote, "current.ech")
	previous := filepath.Join(remote, "previous.ech")
	b64 := filepath.Join(remote, "ech.b64")
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), startReceiverHost(t, remote)+fmt.Sprintf(`
ech edge {
	public-name example.test

	rotate {
		every 30d
		grace-period 5m
	}

	deploy remote-ech {
		host web1
		current %q
		previous %q
		config-b64 %q
		mode 0600
	}
}
`, current, previous, b64))
	args := []string{"--config", cfgPath, "--state-dir", filepath.Join(work, "state")}

	mustGibcert(t, nil, append(args, "apply", "--yes")...)
	oldCurrent, oldB64 := string(readFile(t, current)), string(readFile(t, b64))

	mustGibcert(t, nil, append(args, "ech", "rotate", "--force", "edge")...)
	if string(readFile(t, current)) == oldCurrent || string(readFile(t, b64)) == oldB64 {
		t.Fatal("rotation did not replace the remote current key and config")
	}
	if got := string(readFile(t, previous)); got != oldCurrent {
		t.Fatalf("remote previous.ech is not the replaced current key:\n%s", got)
	}
}

func TestOpenSSHRemoteHookFailuresAndRollback(t *testing.T) {
	work := t.TempDir()
	remote := filepath.Join(work, "remote")
	if err := os.MkdirAll(remote, 0o755); err != nil {
		t.Fatal(err)
	}
	fullchain := filepath.Join(remote, "fullchain.pem")
	key := filepath.Join(remote, "privkey.pem")
	beforeScript := filepath.Join(work, "before.sh")
	afterScript := filepath.Join(work, "after.sh")
	events := filepath.Join(work, "events")
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), startReceiverHost(t, remote)+fmt.Sprintf(`
ca local-ca {
	type local
}

certificate app {
	ca local-ca
	names app.example.test

	deploy remote-web {
		host web1
		fullchain %q
		key %q
		mode 0600
		before %q
		after %q
	}
}
`, fullchain, key, "sh "+beforeScript, "sh "+afterScript))
	args := []string{"--config", cfgPath, "--state-dir", filepath.Join(work, "state")}

	setBefore := func(body string) { writeFile(t, beforeScript, body+"\n") }
	setAfter := func(status int) {
		writeFile(t, afterScript, fmt.Sprintf("echo \"$GIBCERT_EVENT\" >> %s\nexit %d\n", events, status))
	}
	// wantEvents checks which events the after hook saw since the last call.
	wantEvents := func(want ...string) {
		t.Helper()
		raw, err := os.ReadFile(events)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.RemoveAll(events); err != nil {
			t.Fatal(err)
		}
		if got := strings.Fields(string(raw)); !slices.Equal(got, want) {
			t.Fatalf("after hook events = %v, want %v", got, want)
		}
	}
	deployFails := func(reason string) {
		t.Helper()
		out, err := runGibcert(t, nil, append(args, "deploy", "app")...)
		if err == nil || !strings.Contains(out, reason) {
			t.Fatalf("deploy: err = %v, want failure mentioning %q:\n%s", err, reason, out)
		}
	}

	setBefore("exit 0")
	setAfter(0)
	mustGibcert(t, nil, append(args, "apply", "--yes")...)
	wantEvents("after-deploy")
	first := string(readFile(t, fullchain))

	// A failed after hook leaves the new files installed; a later deploy
	// retries the hook.
	mustGibcert(t, nil, append(args, "issue", "app")...)
	setAfter(1)
	deployFails("after hook")
	wantEvents("after-deploy")
	installed := string(readFile(t, fullchain))
	installedKey := string(readFile(t, key))
	if installed == first {
		t.Fatal("failed after hook rolled back the new certificate")
	}
	setAfter(0)
	mustGibcert(t, nil, append(args, "deploy", "app")...)
	wantEvents("after-deploy")
	mustGibcert(t, nil, append(args, "deploy", "app")...)
	wantEvents()

	// A failed before hook changes nothing and runs the recovery hook.
	mustGibcert(t, nil, append(args, "issue", "app")...)
	setBefore("exit 1")
	deployFails("before hook")
	wantEvents("rollback-deploy")
	if string(readFile(t, fullchain)) != installed || string(readFile(t, key)) != installedKey {
		t.Fatal("remote files changed although the before hook failed")
	}

	// An install failure after the first file was replaced restores it. The
	// hook puts a non-empty directory where the key has to go.
	setBefore(fmt.Sprintf("rm %[1]s && mkdir -p %[1]s/occupied", key))
	deployFails(key)
	wantEvents("rollback-deploy")
	if string(readFile(t, fullchain)) != installed {
		t.Fatal("fullchain was not rolled back after the key failed to install")
	}

	if err := os.RemoveAll(key); err != nil {
		t.Fatal(err)
	}
	setBefore("exit 0")
	mustGibcert(t, nil, append(args, "deploy", "app")...)
	wantEvents("after-deploy")
	if string(readFile(t, fullchain)) == installed {
		t.Fatal("deploy after recovery did not install the pending certificate")
	}
}

func TestOpenSSHRemoteDeployAndReceiverPolicy(t *testing.T) {
	work := t.TempDir()
	allowedDir := filepath.Join(work, "allowed")
	deniedDir := filepath.Join(work, "denied")
	markerPath := filepath.Join(work, "hook-ran")
	for _, d := range []string{allowedDir, deniedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	allowedHook := fmt.Sprintf("touch %s && echo reloaded-over-ssh", markerPath)
	forcedCmd := fmt.Sprintf("%s --allow-dir %s --allow-hook '%s'", gibcertReceiveBin, allowedDir, allowedHook)

	// Use a known_hosts filename containing a space to exercise sshOptionValue
	// quoting against a real OpenSSH client.
	sshd := startSSHD(t, sshdOptions{
		ForcedCommand:  forcedCmd,
		KnownHostsName: "known hosts",
		BannerText:     "gibcert integration test sshd\n",
	})

	stateDir := filepath.Join(work, "state")
	cfgText := fmt.Sprintf(`
ca local-ca {
	type local
	common-name "gibcert SSH Test CA"
	valid-for 30d
}

host web1 {
	address 127.0.0.1
	port %d
	user %q
	identity-file %q
	known-hosts %q
	remote-command %q
}

certificate app {
	ca local-ca
	names app.example.test

	deploy remote-web {
		host web1
		fullchain %q
		key %q
		mode 0600
		after %q
	}
}

ech edge {
	public-name app.example.test

	deploy remote-ech {
		host web1
		current %q
		config-b64 %q
		mode 0600
	}
}
`,
		sshd.Port,
		sshd.User,
		sshd.IdentityFile,
		sshd.KnownHosts,
		gibcertReceiveBin,
		filepath.Join(allowedDir, "fullchain.pem"),
		filepath.Join(allowedDir, "privkey.pem"),
		allowedHook,
		filepath.Join(allowedDir, "current.ech"),
		filepath.Join(allowedDir, "ech.b64"),
	)
	cfgPath := filepath.Join(work, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Real SSH handshake + gibcert-receive OpHello and OpCheck.
	out := mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "host", "test", "web1")
	if !strings.Contains(out, "web1") {
		t.Fatalf("host test output missing host name:\n%s", out)
	}

	// 2. Apply installs local CA cert + ECH over real OpenSSH and runs the allowed hook.
	applyOut := mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "apply", "--yes")
	if !strings.Contains(applyOut, "reloaded-over-ssh") {
		t.Fatalf("apply output missing remote hook output:\n%s", applyOut)
	}
	for _, rel := range []string{"fullchain.pem", "privkey.pem", "current.ech", "ech.b64"} {
		info, err := os.Stat(filepath.Join(allowedDir, rel))
		if err != nil {
			t.Fatalf("expected deployed file %s: %v", rel, err)
		}
		if info.Size() == 0 {
			t.Fatalf("deployed file %s is empty", rel)
		}
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("allowed after hook did not create marker: %v", err)
	}

	// Drift on the remote host is detected by --recheck and overwritten.
	fullchainPath := filepath.Join(allowedDir, "fullchain.pem")
	want := readFile(t, fullchainPath)
	writeFile(t, fullchainPath, "tampered\n")
	mustGibcert(t, nil, "--config", cfgPath, "--state-dir", stateDir, "deploy", "--recheck", "app")
	if got := readFile(t, fullchainPath); string(got) != string(want) {
		t.Fatalf("deploy --recheck did not restore tampered remote fullchain:\n%s", got)
	}

	// 3. Receiver policy denies writes outside --allow-dir.
	deniedPathCfg := strings.ReplaceAll(cfgText, allowedDir, deniedDir)
	deniedPathFile := filepath.Join(work, "denied-dir.scfg")
	if err := os.WriteFile(deniedPathFile, []byte(deniedPathCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runGibcert(t, nil, "--config", deniedPathFile, "--state-dir", stateDir, "deploy", "--all", "--recheck"); err == nil {
		t.Fatalf("deploy to disallowed dir succeeded unexpectedly:\n%s", out)
	} else if !strings.Contains(strings.ToLower(out), "allow") && !strings.Contains(strings.ToLower(out), "denied") && !strings.Contains(strings.ToLower(out), "outside") {
		t.Fatalf("unexpected error for disallowed dir:\n%s", out)
	}
	if entries, _ := os.ReadDir(deniedDir); len(entries) != 0 {
		t.Fatalf("denied directory was written to: %v", entries)
	}

	// 4. Receiver policy denies hooks not in --allow-hook.
	deniedHookCfg := strings.Replace(cfgText, allowedHook, "echo unauthorized-hook", 1)
	deniedHookFile := filepath.Join(work, "denied-hook.scfg")
	if err := os.WriteFile(deniedHookFile, []byte(deniedHookCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runGibcert(t, nil, "--config", deniedHookFile, "--state-dir", stateDir, "deploy", "--all", "--recheck"); err == nil {
		t.Fatalf("deploy with disallowed hook succeeded unexpectedly:\n%s", out)
	}

	// 5. StrictHostKeyChecking=yes refuses a mismatched known_hosts entry.
	badKnown := filepath.Join(work, "bad_known_hosts")
	if err := os.WriteFile(badKnown, []byte(fmt.Sprintf("[127.0.0.1]:%d ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", sshd.Port)), 0o600); err != nil {
		t.Fatal(err)
	}
	badHostCfg := strings.Replace(cfgText, sshd.KnownHosts, badKnown, 1)
	badHostFile := filepath.Join(work, "bad-host.scfg")
	if err := os.WriteFile(badHostFile, []byte(badHostCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runGibcert(t, nil, "--config", badHostFile, "--state-dir", stateDir, "host", "test", "web1"); err == nil {
		t.Fatalf("host test with mismatched host key succeeded unexpectedly:\n%s", out)
	}
}
