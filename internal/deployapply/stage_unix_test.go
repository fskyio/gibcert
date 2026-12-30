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

//go:build aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package deployapply

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func assertDeployBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s does not retain expected material: %v", path, err)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode(%s) = %#o, want %#o", path, got, want)
	}
}

func assertNoDeployStages(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".gibcert-") {
				t.Fatalf("staged material left behind: %s", filepath.Join(dir, entry.Name()))
			}
		}
	}
}

func stagedKind(t *testing.T, s *stagedDeploy, kind string) *stagedFile {
	t.Helper()
	for i := range s.files {
		if s.files[i].kind == kind {
			return &s.files[i]
		}
	}
	t.Fatalf("no staged file of kind %q", kind)
	return nil
}

func TestRollbackRetainsBackupOnRestoreFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permission failures")
	}
	root := t.TempDir()
	pubDir := filepath.Join(root, "public")
	privDir := filepath.Join(root, "private")
	for _, d := range []string{pubDir, privDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fcDst := filepath.Join(pubDir, "fullchain.pem")
	keyDst := filepath.Join(privDir, "key.pem")
	prevFC := []byte("old-fullchain")
	prevKey := []byte("old-key")
	mode := fs.FileMode(0o640)
	if err := os.WriteFile(fcDst, prevFC, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyDst, prevKey, mode); err != nil {
		t.Fatal(err)
	}
	req := Request{
		Cert: "service", Target: "local", Mode: &mode,
		Files: []File{
			{Kind: "fullchain", Path: fcDst, Data: []byte("new-fullchain")},
			{Kind: "key", Path: keyDst, Data: []byte("new-key")},
		},
	}
	var staged stagedDeploy
	defer staged.cleanup()
	if err := staged.prepare(req, io.Discard); err != nil {
		t.Fatal(err)
	}
	// Backups are owner-only until rollback restores the original 0640.
	assertMode(t, stagedKind(t, &staged, "fullchain").backup, 0o600)
	assertMode(t, stagedKind(t, &staged, "key").backup, 0o600)
	if err := staged.install(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(privDir, 0o755)
	backup := stagedKind(t, &staged, "key").backup
	err := staged.rollback()
	if err == nil || !strings.Contains(err.Error(), backup) {
		t.Fatalf("rollback = %v, want retained backup path %s", err, backup)
	}
	staged.cleanup()
	assertDeployBytes(t, backup, prevKey)
	assertDeployBytes(t, keyDst, []byte("new-key"))
	assertDeployBytes(t, fcDst, prevFC)
	if err := os.Chmod(privDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, keyDst); err != nil {
		t.Fatal(err)
	}
	assertDeployBytes(t, keyDst, prevKey)
}

func TestApplyReplacesSymlinkWithoutReadingThrough(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o640); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "deploy")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "fullchain.pem")
	if err := os.Symlink(secret, dst); err != nil {
		t.Fatal(err)
	}
	req := Request{Cert: "c", Target: "t", Files: []File{{Kind: "fullchain", Path: dst, Data: []byte("fullchain")}}}

	if _, err := Apply(req, ApplyOptions{RefuseSymlinks: true}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("Apply refusing symlinks = %v, want symbolic link error", err)
	}

	var out bytes.Buffer
	staged := stagedDeploy{}
	defer staged.cleanup()
	if err := staged.prepare(req, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "replacing symbolic link") {
		t.Fatalf("output %q, want symbolic link warning", out.String())
	}
	if got := staged.result.Changed; len(got) != 1 || got[0] != "fullchain" {
		t.Fatalf("changed = %v, want fullchain", got)
	}
	if f := stagedKind(t, &staged, "fullchain"); f.backup != "" || !f.link || f.linkTarget != secret {
		t.Fatalf("staged link backup %q, link %v to %q; want only the target %q recorded", f.backup, f.link, f.linkTarget, secret)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Fatalf("staging left %v (%v), want the link and one staged file", entries, err)
	}
	if err := staged.install(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(dst); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("installed destination is not a regular file: %v", err)
	}
	assertDeployBytes(t, dst, []byte("fullchain"))
	assertMode(t, dst, 0o644)
	if err := staged.rollback(); err != nil {
		t.Fatal(err)
	}
	staged.cleanup()
	if target, err := os.Readlink(dst); err != nil || target != secret {
		t.Fatalf("rollback did not restore the link: %q, %v", target, err)
	}
	assertDeployBytes(t, secret, []byte("secret"))
	assertMode(t, secret, 0o640)
	assertNoDeployStages(t, dir)

	if _, err := Apply(req, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(dst); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("applied destination is not a regular file: %v", err)
	}
	assertDeployBytes(t, secret, []byte("secret"))
	assertNoDeployStages(t, dir)
}

func TestRollbackReportsLinkTargetWhenRestoreFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permission failures")
	}
	dir := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	dst := filepath.Join(dir, "fullchain.pem")
	target := filepath.Join(dir, "elsewhere.pem")
	if err := os.Symlink(target, dst); err != nil {
		t.Fatal(err)
	}
	req := Request{Cert: "c", Target: "t", Files: []File{{Kind: "fullchain", Path: dst, Data: []byte("fullchain")}}}
	var staged stagedDeploy
	defer staged.cleanup()
	if err := staged.prepare(req, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := staged.install(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	err := staged.rollback()
	if err == nil || !strings.Contains(err.Error(), "symbolic link to \""+target+"\"") {
		t.Fatalf("rollback = %v, want the link target reported", err)
	}
	assertDeployBytes(t, dst, []byte("fullchain"))
}

func TestApplyDoesNotInheritFromKeyInSharedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key.pem")
	fullchain := filepath.Join(dir, "fullchain.pem")
	for _, path := range []string{key, fullchain} {
		if err := os.WriteFile(path, []byte("planted"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	req := Request{Cert: "c", Target: "t", Files: []File{
		{Kind: "fullchain", Path: fullchain, Data: []byte("fullchain")},
		{Kind: "key", Path: key, Data: []byte("key")},
	}}
	var out bytes.Buffer
	if _, err := Apply(req, ApplyOptions{Out: &out}); err != nil {
		t.Fatal(err)
	}
	assertMode(t, key, 0o600)
	assertMode(t, fullchain, 0o640)
	if !strings.Contains(out.String(), key+": not inheriting") {
		t.Fatalf("output %q, want untrusted key warning", out.String())
	}
}

func TestApplyDryRunCreatesAndWritesNothing(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "existing")
	if err := os.Mkdir(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(existing, "key.pem")
	if err := os.WriteFile(key, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(root, "missing")
	req := Request{Cert: "c", Target: "t", Files: []File{
		{Kind: "fullchain", Path: filepath.Join(missing, "sub", "fullchain.pem"), Data: []byte("fullchain")},
		{Kind: "key", Path: key, Data: []byte("key")},
	}}
	res, err := Apply(req, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Changed, ","); got != "fullchain,key" {
		t.Fatalf("changed = %q, want fullchain,key", got)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("dry run created %s: %v", missing, err)
	}
	assertDeployBytes(t, key, []byte("old"))
	assertNoDeployStages(t, root, existing)

	// Digest-only dry-run reports changes accurately without sending key bytes.
	digestReq := req.DigestOnly()
	for _, f := range digestReq.Files {
		if len(f.Data) != 0 || f.SHA256 == "" {
			t.Fatalf("DigestOnly left data or missed sha256: %+v", f)
		}
	}
	res, err = Apply(digestReq, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("digest dry run: %v", err)
	}
	if got := strings.Join(res.Changed, ","); got != "fullchain,key" {
		t.Fatalf("digest dry run changed = %q, want fullchain,key", got)
	}
	// Matching digest reports no change.
	sameReq := Request{Cert: "c", Target: "t", Files: []File{
		{Kind: "key", Path: key, SHA256: SHA256Hex([]byte("old"))},
	}}
	res, err = Apply(sameReq, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("matching digest dry run: %v", err)
	}
	if len(res.Changed) != 0 {
		t.Fatalf("matching digest dry run changed = %v, want empty", res.Changed)
	}
	// Digest-only requests are rejected for real applies.
	if _, err := Apply(digestReq, ApplyOptions{}); err == nil {
		t.Fatal("Apply accepted digest-only request without DryRun")
	}

	blocker := filepath.Join(root, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	req.Files = []File{{Kind: "fullchain", Path: filepath.Join(blocker, "sub", "fullchain.pem"), Data: []byte("fullchain")}}
	if _, err := Apply(req, ApplyOptions{DryRun: true}); err == nil {
		t.Fatal("dry run accepted a destination below a regular file")
	}
}

func TestApplyDoesNotWaitForHookBackgroundOutput(t *testing.T) {
	saved := hookWaitDelay
	hookWaitDelay = 100 * time.Millisecond
	t.Cleanup(func() { hookWaitDelay = saved })
	dst := filepath.Join(t.TempDir(), "fullchain.pem")
	req := Request{Cert: "c", Target: "t", Files: []File{{Kind: "fullchain", Path: dst, Data: []byte("fullchain")}}, After: "sleep 3 &"}
	var out, hook bytes.Buffer
	start := time.Now()
	res, err := Apply(req, ApplyOptions{Out: &out, HookStdout: &hook, HookStderr: &hook})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Apply waited %v for the hook's background process", elapsed)
	}
	if len(res.Changed) != 1 || !strings.Contains(out.String(), "background process") {
		t.Fatalf("changed %v, output %q", res.Changed, out.String())
	}
}

type ownedInfo struct {
	mode fs.FileMode
	uid  uint32
}

func (i ownedInfo) Name() string       { return "owned" }
func (i ownedInfo) Size() int64        { return 0 }
func (i ownedInfo) Mode() fs.FileMode  { return i.mode }
func (i ownedInfo) ModTime() time.Time { return time.Time{} }
func (i ownedInfo) IsDir() bool        { return i.mode.IsDir() }
func (i ownedInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid} }

func TestTrustedToInheritRejectsPlantedKeys(t *testing.T) {
	const euid, other = 0, 1000
	for _, tc := range []struct {
		name    string
		dirMode fs.FileMode
		dirUID  uint32
		fileUID uint32
		trusted bool
	}{
		{"own file in private directory", 0o755, euid, euid, true},
		{"directory owner's file", 0o750, other, other, true},
		{"another user's file", 0o755, euid, other, false},
		{"group-writable directory", 0o775, euid, euid, false},
		{"sticky world-writable directory", fs.ModeSticky | 0o777, euid, euid, false},
	} {
		dir := ownedInfo{mode: fs.ModeDir | tc.dirMode, uid: tc.dirUID}
		file := ownedInfo{mode: 0o640, uid: tc.fileUID}
		if got := trustedToInherit(dir, file, euid); got != tc.trusted {
			t.Errorf("%s: trusted = %v, want %v", tc.name, got, tc.trusted)
		}
	}
}
