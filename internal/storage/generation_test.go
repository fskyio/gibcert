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

package storage

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

const testCertName = "example.com"

// testGeneration returns material for a new key. Without full, it has neither a
// chain nor a credential list, like some CAs and all imports.
func testGeneration(t *testing.T, serial int64, full bool) (CertGeneration, crypto.Signer) {
	t.Helper()
	key, err := GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(serial int64) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{testCertName}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	leaf := cert(serial)
	g := CertGeneration{
		Material: Material{Cert: EncodeCerts(leaf), Fullchain: EncodeCerts(leaf), Key: keyPEM},
		Meta:     CertMeta{Name: testCertName, SerialNumber: big.NewInt(serial).String()},
	}
	if full {
		issuer := cert(serial + 1000)
		g.Chain = EncodeCerts(issuer)
		g.Fullchain = EncodeCerts(leaf, issuer)
		g.CredentialList = CredentialPath([]byte{0, 1, byte(serial)}, g.Fullchain)
	}
	return g, key
}

func commit(t *testing.T, store *Store, g CertGeneration) string {
	t.Helper()
	archived, err := store.CommitCert(testCertName, g, time.Now())
	if err != nil {
		t.Fatalf("CommitCert: %v", err)
	}
	return archived
}

// assertGeneration checks that g is stored completely and nothing else is.
func assertGeneration(t *testing.T, store *Store, g CertGeneration) {
	t.Helper()
	got, err := store.ReadCertMaterial(testCertName)
	if err != nil {
		t.Fatalf("ReadCertMaterial: %v", err)
	}
	want := g.Material
	if want.CredentialList == nil {
		want.CredentialList = CredentialPath(nil, want.Fullchain)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored material got %q, want %q", got, want)
	}
	meta, err := store.LoadCertMeta(testCertName)
	if err != nil || meta.SerialNumber != g.Meta.SerialNumber {
		t.Fatalf("stored metadata got %+v, %v; want serial %s", meta, err, g.Meta.SerialNumber)
	}
	paths := store.CertPaths(testCertName)
	assertFileMode(t, paths.Key, 0o600)
	assertFileMode(t, paths.Cert, 0o644)
	assertFileMode(t, paths.Meta, 0o600)
	for _, dir := range []string{stagingDir, pendingDir} {
		if _, err := os.Lstat(filepath.Join(paths.Dir, dir)); !os.IsNotExist(err) {
			t.Fatalf("%s is left over: %v", dir, err)
		}
	}
}

func TestCommitCertReplacesWholeGeneration(t *testing.T) {
	store := New(t.TempDir())
	paths := store.CertPaths(testCertName)
	full, _ := testGeneration(t, 1, true)
	if archived := commit(t, store, full); archived != "" {
		t.Fatalf("first generation archived %q", archived)
	}
	assertGeneration(t, store, full)

	// The staged next key goes live, so it stops being the next key. The
	// previous chain and credential list have no successor.
	bare, nextKey := testGeneration(t, 2, false)
	if err := WriteKey(paths.KeyNext, nextKey); err != nil {
		t.Fatal(err)
	}
	archived := commit(t, store, bare)
	assertGeneration(t, store, bare)
	assertFileContent(t, archived, string(full.Key))
	assertFileMode(t, archived, 0o600)
	if _, err := os.Stat(paths.KeyNext); !os.IsNotExist(err) {
		t.Fatalf("promoted next key is still staged: %v", err)
	}

	// A renewal that keeps the key archives nothing, and leaves an unrelated
	// next key alone.
	_, otherKey := testGeneration(t, 3, false)
	if err := WriteKey(paths.KeyNext, otherKey); err != nil {
		t.Fatal(err)
	}
	if archived := commit(t, store, bare); archived != "" {
		t.Fatalf("unchanged key was archived as %q", archived)
	}
	if _, err := os.Stat(paths.KeyNext); err != nil {
		t.Fatalf("unrelated next key: %v", err)
	}
}

func TestCommitCertFailureKeepsPreviousGeneration(t *testing.T) {
	old, _ := testGeneration(t, 1, true)
	next, _ := testGeneration(t, 2, true)

	t.Run("inconsistent material", func(t *testing.T) {
		mixes := map[string]func(m *Material){
			"key":             func(m *Material) { m.Key = old.Key },
			"cert":            func(m *Material) { m.Cert = old.Cert },
			"chain":           func(m *Material) { m.Chain = old.Chain },
			"fullchain":       func(m *Material) { m.Fullchain = old.Fullchain },
			"credential list": func(m *Material) { m.CredentialList = old.CredentialList },
			"no key":          func(m *Material) { m.Key = nil },
			"no cert":         func(m *Material) { m.Cert = nil },
		}
		for name, mix := range mixes {
			store := New(t.TempDir())
			commit(t, store, old)
			g := next
			mix(&g.Material)
			if _, err := store.CommitCert(testCertName, g, time.Now()); !errors.Is(err, ErrMaterialMismatch) {
				t.Errorf("%s: CommitCert got %v, want ErrMaterialMismatch", name, err)
			}
			assertGeneration(t, store, old)
		}
	})
	t.Run("directory not writable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		store := New(t.TempDir())
		commit(t, store, old)
		dir := store.CertDir(testCertName)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if _, err := store.CommitCert(testCertName, next, time.Now()); err == nil {
			t.Fatal("CommitCert succeeded in a read-only directory")
		}
		assertGeneration(t, store, old)
	})
	t.Run("killed while staging", func(t *testing.T) {
		store := New(t.TempDir())
		commit(t, store, old)
		staging := filepath.Join(store.CertDir(testCertName), stagingDir)
		if err := os.Mkdir(staging, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staging, "privkey.pem"), next.Key, 0o600); err != nil {
			t.Fatal(err)
		}
		// Staged files are not committed, so they do not get in the way.
		if _, err := store.ReadCertMaterial(testCertName); err != nil {
			t.Fatalf("ReadCertMaterial: %v", err)
		}
		if err := store.RecoverCerts(); err != nil {
			t.Fatalf("RecoverCerts: %v", err)
		}
		assertGeneration(t, store, old)
	})
}

// TestRecoverCertAfterInterruption stops the installation of a committed
// generation at every file in turn. A directory in the way of a file makes
// replacing it fail.
func TestRecoverCertAfterInterruption(t *testing.T) {
	for _, full := range []bool{true, false} {
		for _, file := range []string{"cert.pem", "chain.pem", "fullchain.pem", "credential-list.pem", "meta.json"} {
			t.Run(map[bool]string{true: "replace ", false: "remove or replace "}[full]+file, func(t *testing.T) {
				store := New(t.TempDir())
				paths := store.CertPaths(testCertName)
				old, _ := testGeneration(t, 1, true)
				commit(t, store, old)
				next, nextKey := testGeneration(t, 2, full)
				if err := WriteKey(paths.KeyNext, nextKey); err != nil {
					t.Fatal(err)
				}
				obstacle := filepath.Join(paths.Dir, file)
				if err := os.Remove(obstacle); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(obstacle, "x"), 0o755); err != nil {
					t.Fatal(err)
				}

				if _, err := store.CommitCert(testCertName, next, time.Now()); err == nil {
					t.Fatal("CommitCert succeeded despite the obstacle")
				}
				if _, err := store.ReadCertMaterial(testCertName); err == nil {
					t.Fatal("half of an update was read as valid material")
				}
				if err := store.SaveCertMeta(testCertName, CertMeta{}); err == nil {
					t.Fatal("metadata was saved, and would be lost when the update finishes")
				}
				if err := store.RecoverCerts(); err == nil {
					t.Fatal("RecoverCerts did not report the obstacle")
				}

				if err := os.RemoveAll(obstacle); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if err := store.RecoverCerts(); err != nil {
						t.Fatalf("RecoverCerts: %v", err)
					}
					assertGeneration(t, store, next)
					if _, err := os.Stat(paths.KeyNext); !os.IsNotExist(err) {
						t.Fatalf("promoted next key is still staged: %v", err)
					}
				}
			})
		}
	}
}

func TestRecoverCertsContinuesAfterFailure(t *testing.T) {
	store := New(t.TempDir())
	stuck := filepath.Join(store.CertDir("a.example"), pendingDir, "unexpected")
	if err := os.MkdirAll(stuck, 0o755); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(store.CertDir("b.example"), stagingDir)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := store.RecoverCerts(); err == nil {
		t.Fatal("RecoverCerts did not report the stuck certificate")
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatalf("the certificate after the stuck one was not handled: %v", err)
	}
}

// A deployer reads without the state lock. It may see an update in progress,
// but never a mix of two generations.
func TestReadCertMaterialDuringUpdates(t *testing.T) {
	store := New(t.TempDir())
	full, _ := testGeneration(t, 1, true)
	bare, _ := testGeneration(t, 2, false)
	commit(t, store, full)
	wantBare := bare.Material
	wantBare.CredentialList = CredentialPath(nil, bare.Fullchain)

	done := make(chan error, 1)
	go func() {
		for i := range 20 {
			g := bare
			if i%2 == 1 {
				g = full
			}
			g.Meta.IssuedAt = time.Now()
			if _, err := store.CommitCert(testCertName, g, time.Now()); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for {
		m, err := store.ReadCertMaterial(testCertName)
		if err != nil && !errors.Is(err, ErrMaterialMismatch) {
			t.Fatalf("ReadCertMaterial: %v", err)
		}
		if err == nil && !reflect.DeepEqual(m, full.Material) && !reflect.DeepEqual(m, wantBare) {
			t.Fatalf("read a mix of two generations: %q", m)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("CommitCert: %v", err)
			}
			assertGeneration(t, store, full)
			return
		default:
		}
	}
}

func TestMaterialRequiresCompleteChain(t *testing.T) {
	g, _ := testGeneration(t, 1, true)
	other, _ := testGeneration(t, 2, true)
	g.Fullchain = append(g.Fullchain, other.Chain...)
	complete := append(slices.Clone(g.Chain), other.Chain...)
	for name, chain := range map[string][]byte{
		"missing":       nil,
		"malformed":     []byte("invalid PEM\n"),
		"truncated":     g.Chain,
		"duplicate":     append(slices.Clone(g.Chain), g.Chain...),
		"reordered":     append(slices.Clone(other.Chain), g.Chain...),
		"trailing junk": append(slices.Clone(complete), "invalid PEM\n"...),
		"broken block":  append([]byte("-----BEGIN CERTIFICATE-----\nbroken\n"), complete...),
	} {
		t.Run(name, func(t *testing.T) {
			m := g.Material
			m.Chain = chain
			if err := m.Check(); !errors.Is(err, ErrMaterialMismatch) {
				t.Fatalf("Check returned %v for a %s chain with an intact fullchain", err, name)
			}
		})
	}
	g.Chain = complete
	if err := g.Check(); err != nil {
		t.Fatalf("complete chain: %v", err)
	}
	g.Chain = append(g.Chain, other.Chain...)
	g.Fullchain = append(g.Fullchain, other.Chain...)
	if err := g.Check(); !errors.Is(err, ErrMaterialMismatch) {
		t.Fatalf("duplicate issuer in both files: %v", err)
	}
}
