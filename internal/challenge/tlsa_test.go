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

package challenge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"testing"
)

func TestTLSARDataAndSPKIHash(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	got256, err := SPKIHash(&key.PublicKey, 1)
	if err != nil {
		t.Fatalf("SPKIHash(1): %v", err)
	}
	want256 := sha256.Sum256(spki)
	if hex.EncodeToString(got256) != hex.EncodeToString(want256[:]) {
		t.Fatalf("SPKIHash(1) = %x, want %x", got256, want256)
	}
	if got, want := TLSARData(3, 1, 1, got256), "3 1 1 "+hex.EncodeToString(want256[:]); got != want {
		t.Fatalf("TLSARData = %q, want %q", got, want)
	}

	got512, err := SPKIHash(&key.PublicKey, 2)
	if err != nil {
		t.Fatalf("SPKIHash(2): %v", err)
	}
	want512 := sha512.Sum512(spki)
	if hex.EncodeToString(got512) != hex.EncodeToString(want512[:]) {
		t.Fatalf("SPKIHash(2) = %x, want %x", got512, want512)
	}

	if _, err := SPKIHash(&key.PublicKey, 99); err == nil {
		t.Fatal("SPKIHash(99) succeeded, want error")
	}
	if _, err := SPKIHash("not-a-key", 1); err == nil {
		t.Fatal("SPKIHash invalid key succeeded, want error")
	}
}
