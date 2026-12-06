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

package onion

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/secrets"
)

func TestParseNameAndAddressRoundTrip(t *testing.T) {
	// RFC 9799 sections 2 & 6.4.2 example Tor v3 addresses.
	valid := []struct {
		input    string
		wantRoot string
		wildcard bool
	}{
		{
			input:    "5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion",
			wantRoot: "5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion",
		},
		{
			input:    "www.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion",
			wantRoot: "5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion",
		},
		{
			input:    "*.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion",
			wantRoot: "5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion",
			wildcard: true,
		},
		{
			input:    "*.API.5ANEBU2GLYC235WBBOP3M2UKZLAPTPKQ333VDTDVCJPIGYB7X2I2M2QD.ONION",
			wantRoot: "5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion",
			wildcard: true,
		},
	}

	for _, tc := range valid {
		if !IsOnionName(tc.input) {
			t.Errorf("IsOnionName(%q) = false, want true", tc.input)
		}
		got, err := ParseName(tc.input)
		if err != nil {
			t.Fatalf("ParseName(%q): %v", tc.input, err)
		}
		if got.Root != tc.wantRoot {
			t.Errorf("ParseName(%q).Root = %q, want %q", tc.input, got.Root, tc.wantRoot)
		}
		if got.Wildcard != tc.wildcard {
			t.Errorf("ParseName(%q).Wildcard = %v, want %v", tc.input, got.Wildcard, tc.wildcard)
		}
		derived, err := AddressFromPublicKey(got.PublicKey)
		if err != nil {
			t.Fatalf("AddressFromPublicKey: %v", err)
		}
		if derived != tc.wantRoot {
			t.Errorf("AddressFromPublicKey = %q, want %q", derived, tc.wantRoot)
		}
	}

	invalid := []struct {
		input   string
		wantErr string
	}{
		{"", "empty"},
		{"example.com", "not a .onion"},
		{"onion", "not a .onion"},
		{"*.onion", "missing .onion address"},
		{"facebookcorewwwi.onion", "v2 .onion addresses are not supported"},
		{"sub.facebookcorewwwi.onion", "v2 .onion addresses are not supported"},
		{"short.onion", "invalid Tor v3 .onion address length"},
		// Bad checksum (flipped pubkey character while preserving version 0x03).
		{"6anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion", "checksum"},
		// Bad version byte (flipped version bits).
		{"5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2ed.onion", "unsupported .onion version"},
		// Trailing dot rejected.
		{"5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion.", "trailing dot"},
		// Misplaced wildcard.
		{"a.*.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion", "wildcard"},
		// Bad subdomain label.
		{"-bad.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion", "invalid label"},
	}

	for _, tc := range invalid {
		if _, err := ParseName(tc.input); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("ParseName(%q) err = %v, want substring %q", tc.input, err, tc.wantErr)
		}
	}
}

func TestExpandedEd25519RFC8032Vectors(t *testing.T) {
	// Official RFC 8032 section 7.1 Ed25519 test vectors 1, 2, and 3.
	vectors := []struct {
		name string
		seed string
		pub  string
		msg  string
		sig  string
	}{
		{
			name: "TEST 1 (empty message)",
			seed: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
			pub:  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
			msg:  "",
			sig: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
				"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
		},
		{
			name: "TEST 2 (1 byte)",
			seed: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
			pub:  "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
			msg:  "72",
			sig: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
				"085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
		},
		{
			name: "TEST 3 (2 bytes)",
			seed: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
			pub:  "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
			msg:  "af82",
			sig: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
				"18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
		},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			seed := mustHex(t, v.seed)
			wantPub := mustHex(t, v.pub)
			msg := mustHex(t, v.msg)
			wantSig := mustHex(t, v.sig)

			k, err := NewKeyFromSeed(seed)
			if err != nil {
				t.Fatalf("NewKeyFromSeed: %v", err)
			}
			if !bytes.Equal(k.PublicKeyBytes(), wantPub) {
				t.Fatalf("pub = %x, want %x", k.PublicKeyBytes(), wantPub)
			}
			sig, err := k.Sign(rand.Reader, msg, crypto.Hash(0))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if !bytes.Equal(sig, wantSig) {
				t.Fatalf("sig = %x, want %x", sig, wantSig)
			}
		})
	}
}

func TestExpandedEd25519MatchesStdlibAndSupportsNonSeedKeys(t *testing.T) {
	// Cross-check 64 random seeds byte-for-byte against Go stdlib crypto/ed25519.
	for i := 0; i < 64; i++ {
		var seed [ed25519.SeedSize]byte
		if _, err := rand.Read(seed[:]); err != nil {
			t.Fatal(err)
		}
		stdKey := ed25519.NewKeyFromSeed(seed[:])
		k, err := NewKeyFromSeed(seed[:])
		if err != nil {
			t.Fatalf("NewKeyFromSeed: %v", err)
		}
		if !bytes.Equal(k.PublicKeyBytes(), stdKey.Public().(ed25519.PublicKey)) {
			t.Fatalf("iteration %d: derived public key differs from stdlib", i)
		}
		msg := make([]byte, i*3+1)
		if _, err := rand.Read(msg); err != nil {
			t.Fatal(err)
		}
		gotSig, err := k.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		wantSig := ed25519.Sign(stdKey, msg)
		if !bytes.Equal(gotSig, wantSig) {
			t.Fatalf("iteration %d: signature differs from stdlib", i)
		}
	}

	// Test a pure Tor expanded key that was NOT derived from a 32-byte seed
	// (including trailing whitespace byte 0x0a in prefix to also verify binary
	// safety later).
	var expanded [64]byte
	if _, err := rand.Read(expanded[:]); err != nil {
		t.Fatal(err)
	}
	expanded[0] &= 248
	expanded[31] &= 63
	expanded[31] |= 64
	expanded[63] = '\n'

	k, err := NewKeyFromExpanded(expanded[:])
	if err != nil {
		t.Fatalf("NewKeyFromExpanded: %v", err)
	}
	msg := []byte("tor expanded key signature test")
	sig, err := k.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign expanded: %v", err)
	}
	if !ed25519.Verify(k.PublicKeyBytes(), msg, sig) {
		t.Fatal("stdlib ed25519.Verify rejected expanded key signature")
	}
	if _, err := ParseName(k.Address()); err != nil {
		t.Fatalf("derived address %q invalid: %v", k.Address(), err)
	}
}

func TestLoadFromHSDirAndSecretSource(t *testing.T) {
	// Build a Tor expanded key whose last byte is '\n' so whitespace trimming
	// would corrupt it if done erroneously.
	var expanded [64]byte
	if _, err := rand.Read(expanded[:]); err != nil {
		t.Fatal(err)
	}
	expanded[0] &= 248
	expanded[31] &= 63
	expanded[31] |= 64
	expanded[63] = '\n'

	wantKey, err := NewKeyFromExpanded(expanded[:])
	if err != nil {
		t.Fatal(err)
	}

	torSecret := append(append([]byte(nil), torSecretKeyHeader[:]...), expanded[:]...)
	torPub := append(append([]byte(nil), torPublicKeyHeader[:]...), wantKey.PublicKeyBytes()...)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, torSecretKeyFile), torSecret, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, torPublicKeyFile), torPub, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, torHostnameFile), []byte(wantKey.Address()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := LoadFromHSDir(dir)
	if err != nil {
		t.Fatalf("LoadFromHSDir: %v", err)
	}
	if got.Address() != wantKey.Address() {
		t.Fatalf("LoadFromHSDir address = %q, want %q", got.Address(), wantKey.Address())
	}

	// Secret source via file must preserve the trailing '\n' byte in the 96-byte binary key.
	gotFromFile, err := LoadFromSecretSource(context.Background(), secrets.Source{
		File: filepath.Join(dir, torSecretKeyFile),
	})
	if err != nil {
		t.Fatalf("LoadFromSecretSource(file): %v", err)
	}
	if gotFromFile.Address() != wantKey.Address() {
		t.Fatalf("file key address = %q, want %q", gotFromFile.Address(), wantKey.Address())
	}

	// PKCS#8 PEM Ed25519 key via secret source.
	_, stdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(stdPriv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pemKey, err := LoadFromSecretSource(context.Background(), secrets.Source{Value: string(pemBytes)})
	if err != nil {
		t.Fatalf("LoadFromSecretSource(pem): %v", err)
	}
	if !bytes.Equal(pemKey.PublicKeyBytes(), stdPriv.Public().(ed25519.PublicKey)) {
		t.Fatal("PEM key public key mismatch")
	}

	// Mismatched hostname file should fail.
	if err := os.WriteFile(filepath.Join(dir, torHostnameFile), []byte("5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromHSDir(dir); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched hostname err = %v, want mismatch error", err)
	}
}

func TestBuildChallengeCSR(t *testing.T) {
	var expanded [64]byte
	if _, err := rand.Read(expanded[:]); err != nil {
		t.Fatal(err)
	}
	expanded[0] &= 248
	expanded[31] &= 63
	expanded[31] |= 64
	k, err := NewKeyFromExpanded(expanded[:])
	if err != nil {
		t.Fatal(err)
	}

	// Example nonce from RFC 9799 section 3.2 (8 bytes = 64 bits).
	const caNonceB64 = "bI6/MRqV4gw="
	wantCANonce, _ := base64.StdEncoding.DecodeString(caNonceB64)

	der, err := BuildChallengeCSR(k, caNonceB64)
	if err != nil {
		t.Fatalf("BuildChallengeCSR: %v", err)
	}

	// Standard x509 parsing & signature verification must succeed.
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}
	if err := parsed.CheckSignature(); err != nil {
		t.Fatalf("CheckSignature: %v", err)
	}
	pub, ok := parsed.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, k.PublicKeyBytes()) {
		t.Fatalf("CSR public key = %T %x, want %x", parsed.PublicKey, pub, k.PublicKeyBytes())
	}

	// Parse raw PKCS#10 attributes to confirm exact SET OF OCTET STRING wire encoding.
	var outer struct {
		TBS struct {
			Version    int
			Subject    asn1.RawValue
			SPKI       asn1.RawValue
			Attributes []pkcs10OctetStringAttr `asn1:"tag:0"`
		}
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 {
		t.Fatalf("asn1.Unmarshal CSR: err=%v rest=%d", err, len(rest))
	}
	var gotCA, gotApplicant []byte
	for _, attr := range outer.TBS.Attributes {
		switch {
		case attr.Type.Equal(oidCABFCASigningNonce):
			if len(attr.Values) != 1 {
				t.Fatalf("caSigningNonce values len = %d, want 1", len(attr.Values))
			}
			gotCA = attr.Values[0]
		case attr.Type.Equal(oidCABFApplicantSigningNonce):
			if len(attr.Values) != 1 {
				t.Fatalf("applicantSigningNonce values len = %d, want 1", len(attr.Values))
			}
			gotApplicant = attr.Values[0]
		}
	}
	if !bytes.Equal(gotCA, wantCANonce) {
		t.Fatalf("caSigningNonce = %x, want %x", gotCA, wantCANonce)
	}
	if len(gotApplicant) < minNonceBytes {
		t.Fatalf("applicantSigningNonce len = %d, want >= %d", len(gotApplicant), minNonceBytes)
	}

	// Reject short CA nonce (< 64 bits).
	shortNonce := base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4, 5, 6, 7})
	if _, err := BuildChallengeCSR(k, shortNonce); err == nil {
		t.Fatal("short CA nonce was accepted, want error")
	}
}

func TestSignInBandCAA(t *testing.T) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	k, err := NewKeyFromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Unix(1700000000, 0)

	// Case 1: explicit CAA records.
	records := []CAARecord{
		{Flags: 128, Tag: "issue", Value: "acmeforonions.example;validationmethods=onion-csr-01"},
		{Flags: 0, Tag: "iodef", Value: "mailto:example@example.com"},
	}
	signed, err := SignInBandCAA(k, records, expiry)
	if err != nil {
		t.Fatalf("SignInBandCAA: %v", err)
	}
	wantText := "caa 128 issue \"acmeforonions.example;validationmethods=onion-csr-01\"\ncaa 0 iodef \"mailto:example@example.com\""
	if signed.CAA == nil || *signed.CAA != wantText {
		t.Fatalf("CAA = %v, want %q", signed.CAA, wantText)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	wantPayload := "onion-caa|1700000000|" + wantText
	if !ed25519.Verify(k.PublicKeyBytes(), []byte(wantPayload), sigBytes) {
		t.Fatal("in-band CAA signature failed verification")
	}

	// Case 2: empty/null CAA records (RFC 9799 section 6.4).
	signedNull, err := SignInBandCAA(k, nil, expiry)
	if err != nil {
		t.Fatalf("SignInBandCAA(nil): %v", err)
	}
	if signedNull.CAA != nil {
		t.Fatalf("null CAA = %q, want nil", *signedNull.CAA)
	}
	sigNullBytes, err := base64.RawURLEncoding.DecodeString(signedNull.Signature)
	if err != nil {
		t.Fatalf("decode null signature: %v", err)
	}
	if !ed25519.Verify(k.PublicKeyBytes(), []byte("onion-caa|1700000000|"), sigNullBytes) {
		t.Fatal("in-band null CAA signature failed verification")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}
