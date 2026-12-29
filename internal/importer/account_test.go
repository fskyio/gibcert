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

package importer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/storage"
)

func marshalRSAJWK(t *testing.T, k *rsa.PrivateKey) []byte {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	obj := map[string]string{
		"kty": "RSA",
		"n":   b64(k.N.Bytes()),
		"e":   b64(big.NewInt(int64(k.E)).Bytes()),
		"d":   b64(k.D.Bytes()),
		"p":   b64(k.Primes[0].Bytes()),
		"q":   b64(k.Primes[1].Bytes()),
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func marshalECJWK(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	size := (k.Curve.Params().BitSize + 7) / 8
	pubBytes, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	obj := map[string]string{
		"kty": "EC",
		"crv": k.Curve.Params().Name,
		"x":   b64(pubBytes[1 : 1+size]),
		"y":   b64(pubBytes[1+size:]),
		"d":   b64(privBytes),
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseJWKPrivateKeyRSAAndEC(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	parsedRSA, err := ParsePrivateKey(marshalRSAJWK(t, rsaKey))
	if err != nil {
		t.Fatalf("ParsePrivateKey RSA JWK: %v", err)
	}
	if !rsaKey.PublicKey.Equal(parsedRSA.Public()) {
		t.Fatal("parsed RSA JWK public key does not match")
	}
	if err := ValidateACMEAccountKey(parsedRSA); err != nil {
		t.Fatalf("ValidateACMEAccountKey RSA: %v", err)
	}

	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		ecKey, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		parsedEC, err := ParsePrivateKey(marshalECJWK(t, ecKey))
		if err != nil {
			t.Fatalf("ParsePrivateKey EC %s JWK: %v", curve.Params().Name, err)
		}
		if !ecKey.PublicKey.Equal(parsedEC.Public()) {
			t.Fatalf("parsed EC %s JWK public key does not match", curve.Params().Name)
		}
		if err := ValidateACMEAccountKey(parsedEC); err != nil {
			t.Fatalf("ValidateACMEAccountKey EC %s: %v", curve.Params().Name, err)
		}
	}
}

func TestParseJWKRejectsInvalidKeys(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Mismatched public coordinates vs private scalar d.
	b64 := base64.RawURLEncoding.EncodeToString
	otherPub, err := otherEC.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	mismatchJWK, _ := json.Marshal(map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   b64(otherPub[1:33]),
		"y":   b64(otherPub[33:]),
		"d":   b64(ecPriv),
	})
	if _, err := ParseJWKPrivateKey(mismatchJWK); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatched EC JWK got err=%v, want mismatch error", err)
	}

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"missing kty", `{}`, "missing kty"},
		{"unsupported kty", `{"kty":"OKP"}`, "unsupported key type"},
		{"unsupported curve", `{"kty":"EC","crv":"P-224","x":"AA","y":"AA","d":"AA"}`, "unsupported EC curve"},
		{"bad rsa primes", `{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB","p":"AQAB","q":"AQAB"}`, "invalid RSA key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseJWKPrivateKey([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParsePEMRejectsEncryptedAndUnsupportedACMEAccountKeys(t *testing.T) {
	encBlock := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("dummy")})
	if _, err := ParsePEMPrivateKey(encBlock); err == nil || !strings.Contains(err.Error(), "encrypted private keys") {
		t.Fatalf("encrypted PKCS8 got err=%v", err)
	}
	legacyEnc := pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   []byte("dummy"),
	})
	if _, err := ParsePEMPrivateKey(legacyEnc); err == nil || !strings.Contains(err.Error(), "encrypted private keys") {
		t.Fatalf("legacy encrypted PEM got err=%v", err)
	}

	// Multi-block EC PARAMETERS + EC PRIVATE KEY PEM (as produced by openssl ecparam -genkey).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	multiPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})...,
	)
	parsed, err := ParsePEMPrivateKey(multiPEM)
	if err != nil || !ecKey.PublicKey.Equal(parsed.Public()) {
		t.Fatalf("multi-block EC PEM got parsed=%v err=%v", parsed, err)
	}

	// Unsupported ACME account keys (Ed25519 and ML-DSA).
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateACMEAccountKey(edPriv); err == nil || !strings.Contains(err.Error(), "unsupported ACME account key") {
		t.Fatalf("Ed25519 account key got err=%v", err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateACMEAccountKey(mldsaKey); err == nil || !strings.Contains(err.Error(), "unsupported ACME account key") {
		t.Fatalf("ML-DSA account key got err=%v", err)
	}
}

func TestImportAccountFilePermissionsForceAndArchive(t *testing.T) {
	store := storage.New(t.TempDir())
	src := t.TempDir()

	k1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k1Path := filepath.Join(src, "private_key.json")
	if err := os.WriteFile(k1Path, marshalECJWK(t, k1), 0o600); err != nil {
		t.Fatal(err)
	}
	k2DER, err := x509.MarshalPKCS8PrivateKey(k2)
	if err != nil {
		t.Fatal(err)
	}
	k2Path := filepath.Join(src, "account2.key")
	if err := os.WriteFile(k2Path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k2DER}), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

	// Dry-run writes nothing.
	res, err := ImportAccountFile(context.Background(), store, AccountFileOptions{
		Name:      "letsencrypt",
		KeyPath:   k1Path,
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
		Email:     "admin@example.com",
		URL:       "https://acme-v02.api.letsencrypt.org/acme/acct/1",
		DryRun:    true,
		Now:       now,
	})
	if err != nil || len(res) != 1 || res[0].Status != StatusPlanned {
		t.Fatalf("dry-run got res=%+v err=%v", res, err)
	}
	if _, err := os.Stat(store.AccountDir("letsencrypt")); !os.IsNotExist(err) {
		t.Fatalf("dry-run created account dir: %v", err)
	}

	// Real import writes normalized PKCS#8 key + metadata with 0700/0600 perms.
	res, err = ImportAccountFile(context.Background(), store, AccountFileOptions{
		Name:      "letsencrypt",
		KeyPath:   k1Path,
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
		Email:     "admin@example.com",
		URL:       "https://acme-v02.api.letsencrypt.org/acme/acct/1",
		Now:       now,
	})
	if err != nil || len(res) != 1 || res[0].Status != StatusImported {
		t.Fatalf("import got res=%+v err=%v", res, err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(store.AccountDir("letsencrypt")); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("account dir mode got %v err=%v, want 0700", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(store.AccountKeyPath("letsencrypt")); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("account key mode got %v err=%v, want 0600", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(store.AccountMetaPath("letsencrypt")); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("account meta mode got %v err=%v, want 0600", st.Mode().Perm(), err)
		}
	}
	storedKey, err := storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !k1.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("stored key mismatch: err=%v", err)
	}
	meta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil || meta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/1" || meta.Email != "admin@example.com" {
		t.Fatalf("stored meta got %+v err=%v", meta, err)
	}

	// Second import without --force skips.
	res, err = ImportAccountFile(context.Background(), store, AccountFileOptions{
		Name:    "letsencrypt",
		KeyPath: k2Path,
		Now:     now.Add(time.Minute),
	})
	if err != nil || len(res) != 1 || res[0].Status != StatusSkipped {
		t.Fatalf("skip existing got res=%+v err=%v", res, err)
	}

	// Force import archives k1 and stores k2.
	res, err = ImportAccountFile(context.Background(), store, AccountFileOptions{
		Name:    "letsencrypt",
		KeyPath: k2Path,
		Force:   true,
		Now:     now.Add(time.Minute),
	})
	if err != nil || len(res) != 1 || res[0].Status != StatusImported {
		t.Fatalf("force import got res=%+v err=%v", res, err)
	}
	archives, err := store.ListAccountKeyArchives("letsencrypt")
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives got %v err=%v, want 1", archives, err)
	}
	storedKey, err = storage.ReadKey(store.AccountKeyPath("letsencrypt"))
	if err != nil || !k2.PublicKey.Equal(storedKey.Public()) {
		t.Fatalf("force-replaced key mismatch: err=%v", err)
	}
}

func TestImportAccountVerifyAndDeactivatedHandling(t *testing.T) {
	store := storage.New(t.TempDir())
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := marshalECJWK(t, ecKey)

	// Deactivated source account is skipped by default.
	res, err := ImportAccountMaterials(context.Background(), store, []AccountMaterial{{
		Source:    "old",
		Name:      "old",
		KeyRaw:    jwk,
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
		Status:    "deactivated",
	}}, AccountOptions{})
	if err != nil || len(res) != 1 || res[0].Status != StatusSkipped {
		t.Fatalf("deactivated source got res=%+v err=%v", res, err)
	}

	// Verify recovers missing URL and email.
	res, err = ImportAccountMaterials(context.Background(), store, []AccountMaterial{{
		Source:    "le",
		Name:      "letsencrypt",
		KeyRaw:    jwk,
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
	}}, AccountOptions{
		Verify: func(_ context.Context, account, directory string, key crypto.Signer) (*VerifiedAccount, error) {
			if account != "letsencrypt" || directory != "https://acme-v02.api.letsencrypt.org/directory" {
				return nil, errors.New("unexpected account or directory")
			}
			return &VerifiedAccount{
				URL:    "https://acme-v02.api.letsencrypt.org/acme/acct/99",
				Status: "valid",
				Email:  "ops@example.com",
			}, nil
		},
	})
	if err != nil || len(res) != 1 || res[0].Status != StatusImported {
		t.Fatalf("verified import got res=%+v err=%v", res, err)
	}
	meta, err := store.LoadAccountMeta("letsencrypt")
	if err != nil || meta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/99" || meta.Email != "ops@example.com" {
		t.Fatalf("verified meta got %+v err=%v", meta, err)
	}

	// Verify rejects CA-deactivated account.
	res, err = ImportAccountMaterials(context.Background(), store, []AccountMaterial{{
		Source:    "dead",
		Name:      "dead",
		KeyRaw:    jwk,
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
	}}, AccountOptions{
		Verify: func(_ context.Context, _, _ string, _ crypto.Signer) (*VerifiedAccount, error) {
			return &VerifiedAccount{URL: "https://ca/acct/2", Status: "deactivated"}, nil
		},
	})
	if err != nil || len(res) != 1 || res[0].Status != StatusFailed || !strings.Contains(res[0].Detail, "deactivated") {
		t.Fatalf("CA deactivated verify got res=%+v err=%v", res, err)
	}

	// Unsafe name is rejected cleanly.
	res, err = ImportAccountMaterials(context.Background(), store, []AccountMaterial{{
		Source: "bad",
		Name:   "../../outside",
		KeyRaw: jwk,
	}}, AccountOptions{})
	if err != nil || len(res) != 1 || res[0].Status != StatusFailed || !strings.Contains(res[0].Detail, "invalid name") {
		t.Fatalf("unsafe name got res=%+v err=%v", res, err)
	}
}
