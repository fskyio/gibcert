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

package acmeclient

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"gitfield.org/fsky/gibcert/internal/storage"
)

// rolloverCA is an ACME server with one account that keeps track of the key the
// account has, identified by its thumbprint.
type rolloverCA struct {
	*httptest.Server

	mu            sync.Mutex
	key           string
	down          bool
	registrations int
	keyChanges    int
	// onKeyChange decides what happens to the first valid key change.
	onKeyChange func(ca *rolloverCA, w http.ResponseWriter, newKey string)
}

func newRolloverCA(t *testing.T) *rolloverCA {
	t.Helper()
	ca := &rolloverCA{onKeyChange: acceptKeyChange}
	ca.Server = httptest.NewServer(http.HandlerFunc(ca.serve))
	t.Cleanup(ca.Close)
	return ca
}

func acceptKeyChange(ca *rolloverCA, w http.ResponseWriter, newKey string) {
	ca.key = newKey
	w.WriteHeader(http.StatusOK)
}

// locked runs f while no request is being served.
func (ca *rolloverCA) locked(f func()) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	f()
}

func (ca *rolloverCA) setDown(down bool) { ca.locked(func() { ca.down = down }) }

func (ca *rolloverCA) currentKey() (id string) {
	ca.locked(func() { id = ca.key })
	return id
}

// dropConnection ends the request without a reply.
func dropConnection() { panic(http.ErrAbortHandler) }

func (ca *rolloverCA) serve(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.down {
		dropConnection()
	}
	w.Header().Set("Replay-Nonce", "nonce-value")
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/directory":
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   ca.URL + "/nonce",
			"newAccount": ca.URL + "/new-account",
			"newOrder":   ca.URL + "/new-order",
			"revokeCert": ca.URL + "/revoke",
			"keyChange":  ca.URL + "/key-change",
		})
	case "/nonce":
	case "/new-account":
		header, payload := decodeJWS(r.Body)
		var req struct {
			OnlyReturnExisting bool `json:"onlyReturnExisting"`
		}
		_ = json.Unmarshal(payload, &req)
		if !req.OnlyReturnExisting {
			ca.registrations++
		}
		if jwkID(header.JWK) != ca.key {
			acmeProblem(w, http.StatusBadRequest, "accountDoesNotExist")
			return
		}
		w.Header().Set("Location", ca.URL+"/acct/1")
		_, _ = io.WriteString(w, `{"status":"valid"}`)
	case "/key-change":
		ca.keyChanges++
		_, inner := decodeJWS(r.Body)
		header, payload := decodeJWS(strings.NewReader(string(inner)))
		var req struct {
			OldKey json.RawMessage `json:"oldKey"`
		}
		_ = json.Unmarshal(payload, &req)
		if jwkID(req.OldKey) != ca.key {
			acmeProblem(w, http.StatusForbidden, "unauthorized")
			return
		}
		ca.onKeyChange(ca, w, jwkID(header.JWK))
	default:
		http.NotFound(w, r)
	}
}

type jwsHeader struct {
	JWK json.RawMessage `json:"jwk"`
}

func decodeJWS(r io.Reader) (header jwsHeader, payload []byte) {
	var msg struct{ Protected, Payload string }
	_ = json.NewDecoder(r).Decode(&msg)
	protected, _ := base64.RawURLEncoding.DecodeString(msg.Protected)
	_ = json.Unmarshal(protected, &header)
	payload, _ = base64.RawURLEncoding.DecodeString(msg.Payload)
	return header, payload
}

// jwkID is the thumbprint of a JWK in the canonical form the client sends.
func jwkID(jwk []byte) string {
	sum := sha256.Sum256(jwk)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func acmeProblem(w http.ResponseWriter, status int, typ string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:%s","detail":"refused"}`, typ)
}

// rolloverAccount stores an account that is registered at ca, and returns its
// store and the ID of its key.
func rolloverAccount(t *testing.T, ca *rolloverCA) (*storage.Store, string) {
	t.Helper()
	store := storage.New(t.TempDir())
	key, err := storage.GenerateAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAccountMeta(store, "default", ca.URL+"/acct/1", "", ca.URL+"/directory"); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(store.AccountKeyPath("default"), key); err != nil {
		t.Fatal(err)
	}
	id := keyID(t, key)
	ca.locked(func() { ca.key = id })
	return store, id
}

func keyID(t *testing.T, key crypto.Signer) string {
	t.Helper()
	id, err := AccountThumbprint(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func storedKeyID(t *testing.T, path string) string {
	t.Helper()
	key, err := storage.ReadKey(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return keyID(t, key)
}

func rotate(ca *rolloverCA, store *storage.Store) error {
	return RotateAccountKey(context.Background(), store, "default", ca.URL+"/directory", nil, nil)
}

// assertAccountKeys checks that the live key is the one the CA has, that no
// staged key is left, and that no account was registered along the way.
func assertAccountKeys(t *testing.T, ca *rolloverCA, store *storage.Store, wantArchives int) {
	t.Helper()
	if got, want := storedKeyID(t, store.AccountKeyPath("default")), ca.currentKey(); got != want {
		t.Errorf("live account key is %s, but the CA has %s", got, want)
	}
	if got := storedKeyID(t, store.AccountKeyNextPath("default")); got != "" {
		t.Errorf("staged account key %s is left over", got)
	}
	archives, err := store.ListAccountKeyArchives("default")
	if err != nil {
		t.Fatal(err)
	}
	if len(archives) != wantArchives {
		t.Errorf("archived account keys got %v, want %d", archives, wantArchives)
	}
	assertNoRegistration(t, ca)
}

func assertNoRegistration(t *testing.T, ca *rolloverCA) {
	t.Helper()
	ca.locked(func() {
		if ca.registrations != 0 {
			t.Errorf("registered %d accounts", ca.registrations)
		}
	})
}

// The CA switches keys but its reply is lost. The client then resends the
// request, which the CA refuses because the old key signed it.
func TestRotateAccountKeySurvivesLostReply(t *testing.T) {
	ca := newRolloverCA(t)
	store, oldKey := rolloverAccount(t, ca)
	ca.locked(func() {
		ca.onKeyChange = func(ca *rolloverCA, _ http.ResponseWriter, newKey string) {
			ca.key = newKey
			dropConnection()
		}
	})
	if err := rotate(ca, store); err != nil {
		t.Fatalf("RotateAccountKey: %v", err)
	}
	if ca.currentKey() == oldKey {
		t.Fatal("the CA did not switch keys")
	}
	assertAccountKeys(t, ca, store, 1)
}

func TestRotateAccountKeyRefused(t *testing.T) {
	ca := newRolloverCA(t)
	store, oldKey := rolloverAccount(t, ca)
	ca.locked(func() {
		ca.onKeyChange = func(_ *rolloverCA, w http.ResponseWriter, _ string) {
			acmeProblem(w, http.StatusTooManyRequests, "rateLimited")
		}
	})
	if err := rotate(ca, store); err == nil || !strings.Contains(err.Error(), "rateLimited") {
		t.Fatalf("RotateAccountKey got %v, want the refusal", err)
	}
	if ca.currentKey() != oldKey {
		t.Fatal("the CA switched keys")
	}
	staged := storedKeyID(t, store.AccountKeyNextPath("default"))
	if staged == "" || storedKeyID(t, store.AccountKeyPath("default")) != oldKey {
		t.Fatal("a refusal must leave both keys in place")
	}
	ca.locked(func() { ca.onKeyChange = acceptKeyChange })
	if err := rotate(ca, store); err != nil {
		t.Fatal(err)
	}
	if ca.currentKey() != staged {
		t.Fatal("retry replaced the staged key")
	}
	assertAccountKeys(t, ca, store, 1)
}

// interruptRollover rotates the key while the CA goes down during the request,
// after switching keys if accepted is set. The CA is back up afterwards.
func interruptRollover(t *testing.T, ca *rolloverCA, store *storage.Store, accepted bool) {
	t.Helper()
	liveKey := storedKeyID(t, store.AccountKeyPath("default"))
	ca.locked(func() {
		ca.onKeyChange = func(ca *rolloverCA, _ http.ResponseWriter, newKey string) {
			if accepted {
				ca.key = newKey
			}
			ca.down = true
			dropConnection()
		}
	})
	err := rotate(ca, store)
	if err == nil || !strings.Contains(err.Error(), "account.key.next") || !strings.Contains(err.Error(), "rotate-key default") {
		t.Fatalf("interrupted RotateAccountKey got %v, want an error that says how to recover", err)
	}
	if got := storedKeyID(t, store.AccountKeyPath("default")); got != liveKey {
		t.Fatalf("live key changed to %s while the outcome is unknown", got)
	}
	if storedKeyID(t, store.AccountKeyNextPath("default")) == "" {
		t.Fatal("staged key was dropped while the outcome is unknown")
	}
	ca.locked(func() {
		ca.down = false
		ca.onKeyChange = acceptKeyChange
		ca.keyChanges = 0
	})
}

func TestInterruptedRolloverIsSettledOnNextUse(t *testing.T) {
	uses := map[string]func(ca *rolloverCA, store *storage.Store) (*Client, error){
		"LoadOrRegister": func(ca *rolloverCA, store *storage.Store) (*Client, error) {
			return LoadOrRegister(context.Background(), store, AccountOptions{Name: "default", DirectoryURL: ca.URL + "/directory"})
		},
		"LoadExisting": func(ca *rolloverCA, store *storage.Store) (*Client, error) {
			return LoadExisting(context.Background(), store, "default", ca.URL+"/directory")
		},
		// The account has since been pointed at another CA in the config. The
		// CA of the rollover is still the one that knows its outcome.
		"LoadExisting with another directory": func(ca *rolloverCA, store *storage.Store) (*Client, error) {
			return LoadExisting(context.Background(), store, "default", "http://127.0.0.1:0/directory")
		},
	}
	for name, use := range uses {
		for _, accepted := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/accepted=%v", name, accepted), func(t *testing.T) {
				t.Parallel() // the client waits between retries
				ca := newRolloverCA(t)
				store, _ := rolloverAccount(t, ca)
				interruptRollover(t, ca, store, accepted)

				// Settling needs the CA; until it answers, nothing changes.
				ca.setDown(true)
				if _, err := use(ca, store); err == nil {
					t.Fatal("loaded the account without knowing which key the CA has")
				}
				if storedKeyID(t, store.AccountKeyNextPath("default")) == "" {
					t.Fatal("staged key was dropped while the CA was down")
				}
				ca.setDown(false)

				staged := storedKeyID(t, store.AccountKeyNextPath("default"))
				for range 2 {
					client, err := use(ca, store)
					if err != nil {
						t.Fatalf("load account: %v", err)
					}
					if got, want := keyID(t, client.account.PrivateKey), ca.currentKey(); got != want {
						t.Fatalf("client uses key %s, but the CA has %s", got, want)
					}
				}
				if accepted {
					assertAccountKeys(t, ca, store, 1)
				} else if storedKeyID(t, store.AccountKeyNextPath("default")) != staged {
					t.Fatal("a lookup discarded the pending key")
				}
				assertNoRegistration(t, ca)
			})
		}
	}
}

func TestRotateAccountKeyAfterInterruption(t *testing.T) {
	t.Run("accepted", func(t *testing.T) {
		ca := newRolloverCA(t)
		store, _ := rolloverAccount(t, ca)
		interruptRollover(t, ca, store, true)
		accepted := ca.currentKey()
		if err := rotate(ca, store); err != nil {
			t.Fatalf("RotateAccountKey: %v", err)
		}
		ca.locked(func() {
			if ca.keyChanges != 0 || ca.key != accepted {
				t.Errorf("rotated again (%d key changes) instead of finishing the first rotation", ca.keyChanges)
			}
		})
		assertAccountKeys(t, ca, store, 1)
	})
	t.Run("not accepted", func(t *testing.T) {
		ca := newRolloverCA(t)
		store, oldKey := rolloverAccount(t, ca)
		interruptRollover(t, ca, store, false)
		staged := storedKeyID(t, store.AccountKeyNextPath("default"))
		if err := rotate(ca, store); err != nil {
			t.Fatalf("RotateAccountKey: %v", err)
		}
		ca.locked(func() {
			if ca.keyChanges != 1 || ca.key == oldKey || ca.key != staged {
				t.Errorf("did not rotate the key (%d key changes)", ca.keyChanges)
			}
		})
		assertAccountKeys(t, ca, store, 1)
	})
}

func TestRotateAccountKeySurvivesFilesystemFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	ca := newRolloverCA(t)
	store, _ := rolloverAccount(t, ca)
	dir := store.AccountDir("default")
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	ca.locked(func() {
		ca.onKeyChange = func(ca *rolloverCA, w http.ResponseWriter, newKey string) {
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Error(err)
			}
			acceptKeyChange(ca, w, newKey)
		}
	})
	if err := rotate(ca, store); err == nil || !strings.Contains(err.Error(), "account.key.next") {
		t.Fatalf("RotateAccountKey got %v, want an error that names the kept key", err)
	}
	if got, want := storedKeyID(t, store.AccountKeyNextPath("default")), ca.currentKey(); got != want {
		t.Fatalf("staged key is %q, but the CA has %s", got, want)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := rotate(ca, store); err != nil {
		t.Fatalf("RotateAccountKey after the failure: %v", err)
	}
	assertAccountKeys(t, ca, store, 1)
}

func TestUnknownAccountKeysAreKept(t *testing.T) {
	ca := newRolloverCA(t)
	store, oldKey := rolloverAccount(t, ca)
	interruptRollover(t, ca, store, false)
	staged := storedKeyID(t, store.AccountKeyNextPath("default"))
	ca.locked(func() { ca.key = "someone else's" })

	if _, err := LoadOrRegister(context.Background(), store, AccountOptions{Name: "default", DirectoryURL: ca.URL + "/directory"}); err == nil || !strings.Contains(err.Error(), "knows neither") {
		t.Fatalf("LoadOrRegister got %v, want a refusal to guess", err)
	}
	if storedKeyID(t, store.AccountKeyPath("default")) != oldKey || storedKeyID(t, store.AccountKeyNextPath("default")) != staged {
		t.Fatal("an account key was changed")
	}
	assertNoRegistration(t, ca)
}

// An interrupted request can still be in progress when another command loads
// the account. The first lookup sees the old key, then the CA commits the change.
func TestRolloverCompletesAfterFirstRecoveryLookup(t *testing.T) {
	ca := newRolloverCA(t)
	store, _ := rolloverAccount(t, ca)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var pending string
	ca.locked(func() {
		ca.onKeyChange = func(_ *rolloverCA, _ http.ResponseWriter, newKey string) {
			pending = newKey
			cancel()
			dropConnection()
		}
	})
	dir := ca.URL + "/directory"
	if err := RotateAccountKey(ctx, store, "default", dir, nil, nil); err == nil {
		t.Fatal("expected interruption")
	}
	ca.locked(func() {
		if pending == "" || storedKeyID(t, store.AccountKeyNextPath("default")) != pending {
			t.Fatal("the requested key was not staged")
		}
	})
	// The client may refuse to continue while the outcome is uncertain.
	_, _ = LoadExisting(context.Background(), store, "default", dir)
	ca.locked(func() { ca.key = pending })
	client, err := LoadExisting(context.Background(), store, "default", dir)
	if err != nil {
		t.Fatal(err)
	}
	if keyID(t, client.account.PrivateKey) != ca.currentKey() {
		t.Fatalf("the CA switched keys but the client still uses the old one (staged key present: %t)", storedKeyID(t, store.AccountKeyNextPath("default")) != "")
	}
	assertNoRegistration(t, ca)
}
