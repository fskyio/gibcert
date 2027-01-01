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

package deploy

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func TestDeployWritesFilesRunsHookAndShortCircuits(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	writeCanonical(t, store, "example.com")
	hookPath := filepath.Join(root, "hook.log")
	mode := os.FileMode(0o600)
	cert := &config.Certificate{
		Name: "example.com",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: filepath.Join(root, "deploy", "fullchain.pem"),
			Key:       filepath.Join(root, "deploy", "privkey.pem"),
			Mode:      &mode,
			After:     "printf '%s|%s|%s' \"$GIBCERT_CHANGED\" \"$GIBCERT_FULLCHAIN_PATH\" \"$GIBCERT_KEY_PATH\" > " + hookPath,
		}},
	}

	results, err := Deploy(cert, store, os.Stdout)
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if got := strings.Join(results[0].Changed, ","); got != "fullchain,key" {
		t.Fatalf("changed got %q, want fullchain,key", got)
	}
	assertMode(t, cert.Deploys[0].Fullchain, 0o600)
	assertMode(t, cert.Deploys[0].Key, 0o600)
	hook, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(hook); got != "fullchain,key|"+cert.Deploys[0].Fullchain+"|"+cert.Deploys[0].Key {
		t.Fatalf("hook got %q", got)
	}

	if err := os.WriteFile(hookPath, []byte("unchanged"), 0o644); err != nil {
		t.Fatal(err)
	}
	results, err = Deploy(cert, store, os.Stdout)
	if err != nil {
		t.Fatalf("Deploy second time: %v", err)
	}
	if len(results[0].Changed) != 0 {
		t.Fatalf("second deploy changed %v, want none", results[0].Changed)
	}
	hook, err = os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(hook) != "unchanged" {
		t.Fatalf("hook reran on no-op deploy: %q", hook)
	}
	state, err := store.LoadCertDeployState("example.com")
	if err != nil {
		t.Fatalf("LoadCertDeployState: %v", err)
	}
	if len(state.Deploys) != 2 {
		t.Fatalf("deploy state entries got %d, want 2", len(state.Deploys))
	}
}

func TestDeployRunsBeforeHookBeforeWriting(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	material := writeCanonical(t, store, "example.com")
	dst := filepath.Join(root, "deploy", "fullchain.pem")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "before.log")
	t.Setenv("GIBCERT_TEST_SECRET_LEAK", "must-not-leak")
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/gibcert.service")
	cert := &config.Certificate{
		Name: "example.com",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: dst,
			Before:    `printf '%s|%s|%s|%s|' "$GIBCERT_EVENT" "$GIBCERT_CHANGED" "$GIBCERT_TEST_SECRET_LEAK" "$CREDENTIALS_DIRECTORY" > '` + logPath + `'; cat "$GIBCERT_FULLCHAIN_PATH" >> '` + logPath + `'`,
			After:     `printf started > '` + logPath + `.after'`,
		}},
	}

	if _, err := Deploy(cert, store, os.Stdout); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	hook, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(hook); got != "before-deploy|fullchain|||old" {
		t.Fatalf("before hook got %q", got)
	}
	deployed, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(deployed, material.Fullchain) {
		t.Fatalf("deployed content got %q, want the stored fullchain", deployed)
	}

	if err := os.WriteFile(logPath, []byte("unchanged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Deploy(cert, store, os.Stdout); err != nil {
		t.Fatalf("Deploy second time: %v", err)
	}
	hook, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(hook) != "unchanged" {
		t.Fatalf("before hook reran on no-op deploy: %q", hook)
	}
}

// An issuer that stopped halfway leaves files of two certificates behind. None
// of them may reach a server.
func TestDeployRefusesMismatchedMaterial(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	old := writeCanonical(t, store, "example.com")
	paths := store.CertPaths("example.com")
	cert := &config.Certificate{
		Name: "example.com",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: filepath.Join(root, "deploy", "fullchain.pem"),
			Key:       filepath.Join(root, "deploy", "privkey.pem"),
		}},
	}
	for path, data := range map[string][]byte{
		paths.Cert: old.Cert, paths.Fullchain: old.Fullchain, paths.Key: old.Key,
		paths.Chain: []byte("invalid PEM\n"),
	} {
		writeCanonical(t, store, "example.com")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Deploy(cert, store, os.Stdout)
		if !errors.Is(err, storage.ErrMaterialMismatch) || !strings.Contains(err.Error(), "gibcert renew") {
			t.Fatalf("Deploy with an old %s got %v, want a refusal", filepath.Base(path), err)
		}
		if _, err := os.Stat(filepath.Join(root, "deploy")); !os.IsNotExist(err) {
			t.Fatalf("Deploy with an old %s wrote to the destination: %v", filepath.Base(path), err)
		}
	}
}

func TestDeployRefusesRevokedCertificate(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	writeCanonical(t, store, "example.com") // serial number 1
	dst := filepath.Join(root, "fullchain.pem")
	cert := &config.Certificate{Name: "example.com", Deploys: []*config.Deploy{{Name: "local", Fullchain: dst}}}
	revokedAt := time.Now()

	for _, serial := range []string{"1", ""} {
		if err := store.SaveCertMeta("example.com", storage.CertMeta{SerialNumber: serial, RevokedAt: &revokedAt}); err != nil {
			t.Fatal(err)
		}
		if _, err := Deploy(cert, store, os.Stdout); err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("Deploy got %v, want a refusal", err)
		}
	}
	if err := os.WriteFile(store.CertPaths("example.com").Meta, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Deploy(cert, store, os.Stdout); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("Deploy without readable metadata got %v, want a refusal", err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("refused deploy wrote %s: %v", dst, err)
	}

	// The revocation is of an earlier certificate.
	if err := store.SaveCertMeta("example.com", storage.CertMeta{SerialNumber: "7", RevokedAt: &revokedAt}); err != nil {
		t.Fatal(err)
	}
	if _, err := Deploy(cert, store, os.Stdout); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
}

func TestDeployBeforeHookFailureShortCircuitsWrites(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	writeCanonical(t, store, "example.com")
	dst := filepath.Join(root, "deploy", "fullchain.pem")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	cert := &config.Certificate{
		Name: "example.com",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: dst,
			Before:    "exit 23",
			After:     `printf '%s' "$GIBCERT_EVENT" > "$GIBCERT_FULLCHAIN_PATH.recovery"`,
		}},
	}

	if _, err := Deploy(cert, store, os.Stdout); err == nil {
		t.Fatal("Deploy got nil error, want before hook failure")
	}
	deployed, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(deployed); got != "old" {
		t.Fatalf("deployed content got %q, want old", got)
	}
	if _, err := store.LoadCertMeta("example.com"); !os.IsNotExist(err) {
		t.Fatalf("metadata after failed before hook error = %v, want not exist", err)
	}
	recovery, err := os.ReadFile(dst + ".recovery")
	if err != nil || string(recovery) != "rollback-deploy" {
		t.Fatalf("before failure did not invoke recovery: %q, %v", recovery, err)
	}
}

func TestDeployRetriesHookWhenPreviousHookFailed(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	writeCanonical(t, store, "example.com")
	flagPath := filepath.Join(root, "hook.failed")
	logPath := filepath.Join(root, "hook.log")
	cert := &config.Certificate{
		Name: "example.com",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: filepath.Join(root, "deploy", "fullchain.pem"),
			Key:       filepath.Join(root, "deploy", "privkey.pem"),
			After:     `if [ ! -f '` + flagPath + `' ]; then touch '` + flagPath + `'; exit 23; fi; printf '%s' "$GIBCERT_CHANGED" > '` + logPath + `'`,
		}},
	}

	if _, err := Deploy(cert, store, os.Stdout); err == nil {
		t.Fatal("first Deploy got nil error, want hook failure")
	}
	if st, err := store.LoadCertDeployState("example.com"); err != nil || len(st.Deploys) != 0 {
		t.Fatalf("deploy state after failed hook = %+v, %v; want empty", st, err)
	}

	results, err := Deploy(cert, store, os.Stdout)
	if err != nil {
		t.Fatalf("retry Deploy: %v", err)
	}
	if len(results[0].Changed) != 0 {
		t.Fatalf("retry changed %v, want none", results[0].Changed)
	}
	hook, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(hook); got != "fullchain,key" {
		t.Fatalf("retry hook changed got %q, want fullchain,key", got)
	}
	state, err := store.LoadCertDeployState("example.com")
	if err != nil {
		t.Fatalf("LoadCertDeployState: %v", err)
	}
	if len(state.Deploys) != 2 {
		t.Fatalf("deploy state entries got %d, want 2", len(state.Deploys))
	}
}

func TestDeployPreservesExistingModeWhenModeUnset(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	writeCanonical(t, store, "example.com")
	dst := filepath.Join(root, "deploy", "fullchain.pem")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	cert := &config.Certificate{
		Name: "example.com",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: dst,
		}},
	}
	if _, err := Deploy(cert, store, os.Stdout); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	assertMode(t, dst, 0o640)
}

func TestDeployAppliesModeToUnchangedContent(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	material := writeCanonical(t, store, "example.com")
	dst := filepath.Join(root, "deploy", "fullchain.pem")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, material.Fullchain, 0o644); err != nil {
		t.Fatal(err)
	}
	mode := os.FileMode(0o600)
	cert := &config.Certificate{
		Name: "example.com",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: dst,
			Mode:      &mode,
		}},
	}

	results, err := Deploy(cert, store, os.Stdout)
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if len(results[0].Changed) != 0 {
		t.Fatalf("changed got %v, want none for content-identical file", results[0].Changed)
	}
	assertMode(t, dst, 0o600)
}

func TestDeployMissingCanonicalMaterialFailsEarly(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	cert := &config.Certificate{
		Name: "missing.example",
		Deploys: []*config.Deploy{{
			Name:      "local",
			Fullchain: filepath.Join(root, "deploy", "fullchain.pem"),
		}},
	}

	if _, err := Deploy(cert, store, os.Stdout); err == nil || !strings.Contains(err.Error(), "read canonical cert") {
		t.Fatalf("Deploy error = %v, want canonical cert read error", err)
	}
}

func TestRunReloadExportsEnvironment(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "reload.log")
	t.Setenv("GIBCERT_TEST_SECRET_LEAK", "must-not-leak")
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/gibcert.service")
	err := RunReload(`printf '%s|%s|%s|%s|%s' "$GIBCERT_HOOK_API" "$GIBCERT_EVENT" "$GIBCERT_CHANGED_CERTS" "$GIBCERT_TEST_SECRET_LEAK" "$CREDENTIALS_DIRECTORY" > '`+logPath+`'`, []string{"a.example", "b.example"})
	if err != nil {
		t.Fatalf("RunReload: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); got != "1|reload|a.example,b.example||" {
		t.Fatalf("reload env got %q", got)
	}
	if err := RunReload("", []string{"ignored.example"}); err != nil {
		t.Fatalf("empty RunReload: %v", err)
	}
}

func TestUndeployOnlyRemovesMatchingFiles(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	removePath := filepath.Join(root, "deploy", "fullchain.pem")
	keepPath := filepath.Join(root, "deploy", "privkey.pem")
	if err := os.MkdirAll(filepath.Dir(removePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(removePath, []byte("known"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keepPath, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		Name: "example.com",
		Deploys: []storage.CertDeployMeta{
			{Target: "local", Kind: "fullchain", Path: removePath, SHA256: storage.SHA256Hex([]byte("known"))},
			{Target: "local", Kind: "key", Path: keepPath, SHA256: storage.SHA256Hex([]byte("old-key"))},
		},
	}); err != nil {
		t.Fatal(err)
	}

	results, err := Undeploy("example.com", store)
	if err != nil {
		t.Fatalf("Undeploy: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results got %d, want 2", len(results))
	}
	if _, err := os.Stat(removePath); !os.IsNotExist(err) {
		t.Fatalf("matching deploy file still exists: %v", err)
	}
	if _, err := os.Stat(keepPath); err != nil {
		t.Fatalf("changed deploy file should remain: %v", err)
	}
}

// writeCanonical stores new material for name, replacing any earlier one.
func writeCanonical(t *testing.T, store *storage.Store, name string) Material {
	t.Helper()
	key, err := storage.GenerateKey(config.KeySpec{})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}}
	var ders [2][]byte
	for i := range ders {
		if ders[i], err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key); err != nil {
			t.Fatal(err)
		}
	}
	keyPEM, err := storage.EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	m := Material{
		Cert:      storage.EncodeCerts(ders[0]),
		Chain:     storage.EncodeCerts(ders[1]),
		Fullchain: storage.EncodeCerts(ders[:]...),
		Key:       keyPEM,
	}
	paths := store.CertPaths(name)
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{paths.Cert: m.Cert, paths.Chain: m.Chain, paths.Fullchain: m.Fullchain, paths.Key: m.Key} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode got %#o, want %#o", path, got, want)
	}
}

func TestDeployPrivateKeyModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not available on Windows")
	}
	for _, der := range []bool{false, true} {
		for _, tc := range []struct {
			name        string
			unchanged   bool
			existing    os.FileMode
			explicit    os.FileMode
			wantMode    os.FileMode
			wantWarning bool
			wantError   bool
		}{
			{name: "changed inherited group read", existing: 0o640, wantMode: 0o640},
			{name: "changed inherited other read", existing: 0o644, wantMode: 0o640, wantWarning: true},
			{name: "unchanged inherited other read", unchanged: true, existing: 0o644, wantMode: 0o640, wantWarning: true},
			{name: "explicit group read", existing: 0o644, explicit: 0o640, wantMode: 0o640},
			{name: "unsafe explicit", existing: 0o644, explicit: 0o644, wantError: true},
		} {
			t.Run(tc.name+map[bool]string{false: " PEM", true: " DER"}[der], func(t *testing.T) {
				root := t.TempDir()
				if err := os.Chmod(root, 0o755); err != nil {
					t.Fatal(err)
				}
				store := storage.New(filepath.Join(root, "state"))
				data := writeCanonical(t, store, "service").Key
				d := &config.Deploy{Name: "local"}
				dst := filepath.Join(root, "key")
				if der {
					d.KeyDER = dst
					var err error
					data, err = KeyPEMToDER(data)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					d.Key = dst
				}
				if tc.explicit != 0 {
					d.Mode = &tc.explicit
				}
				previous := []byte("old key")
				if tc.unchanged {
					previous = data
				}
				if err := os.WriteFile(dst, previous, tc.existing); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dst, tc.existing); err != nil {
					t.Fatal(err)
				}
				var out bytes.Buffer
				_, err := Deploy(&config.Certificate{Name: "service", Deploys: []*config.Deploy{d}}, store, &out)
				if warned := strings.Contains(out.String(), "narrowing private-key mode"); warned != tc.wantWarning {
					t.Fatalf("narrowing warning %v, want %v; output %q", warned, tc.wantWarning, out.String())
				}
				got, readErr := os.ReadFile(dst)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if tc.wantError {
					if err == nil || !bytes.Equal(got, previous) {
						t.Fatalf("unsafe deployment: error %v, destination changed %v", err, !bytes.Equal(got, previous))
					}
					assertMode(t, dst, tc.existing)
				} else {
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, data) {
						t.Fatal("deployed private key differs from canonical material")
					}
					assertMode(t, dst, tc.wantMode)
				}
			})
		}
	}
}

func TestRequestValidateUsesConfigPathRule(t *testing.T) {
	for _, tc := range []struct {
		path string
		ok   bool
	}{
		{"/ProgramData/gibcert/fullchain.pem", true},
		{"relative/fullchain.pem", false},
		{"", false},
	} {
		req := Request{Cert: "c", Target: "t", Files: []File{{Kind: "fullchain", Path: tc.path}}}
		if err := req.Validate(); (err == nil) != tc.ok {
			t.Errorf("Validate(%q) = %v, want ok %v", tc.path, err, tc.ok)
		}
	}
}

func TestApplyReportsInstalledFilesWhenAfterHookFails(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "fullchain.pem")
	req := Request{Cert: "c", Target: "t", Files: []File{{Kind: "fullchain", Path: dst, Data: []byte("new")}}, After: "exit 3"}
	res, err := Apply(req, ApplyOptions{})
	if err == nil || !strings.Contains(err.Error(), "after hook") {
		t.Fatalf("Apply = %v, want after hook failure", err)
	}
	if len(res.Changed) != 1 || res.Changed[0] != "fullchain" {
		t.Fatalf("changed = %v, want the installed fullchain", res.Changed)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "new" {
		t.Fatalf("installed content = %q, error %v", got, err)
	}
}
