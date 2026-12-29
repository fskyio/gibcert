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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ParsePrivateKey parses a private key encoded as either PEM or RFC 7517 JWK
// JSON (used by Certbot's private_key.json).
func ParsePrivateKey(raw []byte) (crypto.Signer, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty private key")
	}
	if trimmed[0] == '{' {
		return ParseJWKPrivateKey(trimmed)
	}
	return ParsePEMPrivateKey(trimmed)
}

// ParsePEMPrivateKey parses a PEM-encoded private key (PKCS#8, SEC1 EC, or
// PKCS#1 RSA), skipping non-key blocks such as EC PARAMETERS.
func ParsePEMPrivateKey(keyPEM []byte) (crypto.Signer, error) {
	var block *pem.Block
	rest := keyPEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			block = b
			break
		}
	}
	if block == nil {
		return nil, errors.New("no PEM private key block")
	}
	if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(strings.ToUpper(block.Headers["Proc-Type"]), "ENCRYPTED") {
		return nil, errors.New("encrypted private keys are not supported; decrypt the key first")
	}
	var priv any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		priv, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		priv, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		priv, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		if k, e := x509.ParsePKCS8PrivateKey(block.Bytes); e == nil {
			priv = k
		} else if k, e := x509.ParseECPrivateKey(block.Bytes); e == nil {
			priv = k
		} else if k, e := x509.ParsePKCS1PrivateKey(block.Bytes); e == nil {
			priv = k
		} else {
			return nil, fmt.Errorf("unsupported PEM key type %q", block.Type)
		}
	}
	if err != nil {
		return nil, err
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type %T", priv)
	}
	return signer, nil
}

type jwkKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	D   string `json:"d"`
	P   string `json:"p"`
	Q   string `json:"q"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ParseJWKPrivateKey parses an RFC 7517 / RFC 7518 JWK private key for RSA or
// NIST ECDSA (P-256, P-384, P-521) without external dependencies.
func ParseJWKPrivateKey(jwkBytes []byte) (crypto.Signer, error) {
	var k jwkKey
	if err := json.Unmarshal(jwkBytes, &k); err != nil {
		return nil, fmt.Errorf("parse JWK: %w", err)
	}
	switch k.Kty {
	case "RSA":
		return parseJWKRSA(k)
	case "EC":
		return parseJWKEC(k)
	case "":
		return nil, errors.New("parse JWK: missing kty field")
	default:
		return nil, fmt.Errorf("parse JWK: unsupported key type %q (supported: RSA, EC)", k.Kty)
	}
}

func parseJWKRSA(k jwkKey) (*rsa.PrivateKey, error) {
	n, err := decodeJWKBigInt("n", k.N)
	if err != nil {
		return nil, err
	}
	e, err := decodeJWKBigInt("e", k.E)
	if err != nil {
		return nil, err
	}
	d, err := decodeJWKBigInt("d", k.D)
	if err != nil {
		return nil, err
	}
	p, err := decodeJWKBigInt("p", k.P)
	if err != nil {
		return nil, err
	}
	q, err := decodeJWKBigInt("q", k.Q)
	if err != nil {
		return nil, err
	}
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > int64(^uint(0)>>1) {
		return nil, errors.New("parse JWK: invalid RSA exponent")
	}
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: n,
			E: int(e.Int64()),
		},
		D:      d,
		Primes: []*big.Int{p, q},
	}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("parse JWK: invalid RSA key: %w", err)
	}
	priv.Precompute()
	return priv, nil
}

func parseJWKEC(k jwkKey) (*ecdsa.PrivateKey, error) {
	var curve elliptic.Curve
	var fieldSize int
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
		fieldSize = 32
	case "P-384":
		curve = elliptic.P384()
		fieldSize = 48
	case "P-521":
		curve = elliptic.P521()
		fieldSize = 66
	default:
		return nil, fmt.Errorf("parse JWK: unsupported EC curve %q (supported: P-256, P-384, P-521)", k.Crv)
	}
	xBytes, err := decodeJWKBytes("x", k.X)
	if err != nil {
		return nil, err
	}
	yBytes, err := decodeJWKBytes("y", k.Y)
	if err != nil {
		return nil, err
	}
	dBytes, err := decodeJWKBytes("d", k.D)
	if err != nil {
		return nil, err
	}
	if len(xBytes) > fieldSize || len(yBytes) > fieldSize || len(dBytes) > fieldSize {
		return nil, fmt.Errorf("parse JWK: EC %s coordinate exceeds field size", k.Crv)
	}

	priv, err := ecdsa.ParseRawPrivateKey(curve, leftPadBytes(dBytes, fieldSize))
	if err != nil {
		return nil, fmt.Errorf("parse JWK: invalid EC private scalar: %w", err)
	}
	pubBytes, err := priv.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("parse JWK: encode derived EC public key: %w", err)
	}
	wantPub := make([]byte, 1+2*fieldSize)
	wantPub[0] = 0x04
	copy(wantPub[1:1+fieldSize], leftPadBytes(xBytes, fieldSize))
	copy(wantPub[1+fieldSize:], leftPadBytes(yBytes, fieldSize))
	if !bytes.Equal(pubBytes, wantPub) {
		return nil, errors.New("parse JWK: EC public coordinates do not match private scalar")
	}
	return priv, nil
}

func decodeJWKBytes(field, raw string) ([]byte, error) {
	if raw == "" {
		return nil, fmt.Errorf("parse JWK: missing %s parameter", field)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil {
		return nil, fmt.Errorf("parse JWK: decode %s: %w", field, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("parse JWK: empty %s parameter", field)
	}
	return b, nil
}

func decodeJWKBigInt(field, raw string) (*big.Int, error) {
	b, err := decodeJWKBytes(field, raw)
	if err != nil {
		return nil, err
	}
	v := new(big.Int).SetBytes(b)
	if v.Sign() <= 0 {
		return nil, fmt.Errorf("parse JWK: %s must be positive", field)
	}
	return v, nil
}

func leftPadBytes(b []byte, size int) []byte {
	if len(b) == size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

// ValidateACMEAccountKey reports whether key can sign ACME JWS requests in
// gibcert (RSA or ECDSA P-256, P-384, or P-521).
func ValidateACMEAccountKey(key crypto.Signer) error {
	if key == nil {
		return errors.New("account key is nil")
	}
	switch pub := key.Public().(type) {
	case *rsa.PublicKey:
		if pub.N == nil || pub.N.BitLen() < 1024 {
			return errors.New("RSA account key is too small")
		}
		return nil
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		default:
			return fmt.Errorf("unsupported ECDSA account key curve %s (supported: P-256, P-384, P-521)", pub.Params().Name)
		}
	default:
		return fmt.Errorf("unsupported ACME account key type %s (supported: RSA, ECDSA P-256/P-384/P-521)", DescribeKey(pub))
	}
}

// DescribeKey returns a concise human-readable description of a public key.
func DescribeKey(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Params().Name
	case *rsa.PublicKey:
		if k.N != nil {
			return fmt.Sprintf("RSA %d", k.N.BitLen())
		}
		return "RSA"
	case ed25519.PublicKey:
		return "Ed25519"
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return "ML-DSA-44"
		case mldsa.MLDSA65():
			return "ML-DSA-65"
		case mldsa.MLDSA87():
			return "ML-DSA-87"
		default:
			return "ML-DSA"
		}
	default:
		return fmt.Sprintf("%T", pub)
	}
}

// KeyConfigForPublicKey returns the gibcert scfg key parameters matching pub,
// or ok=false when pub does not map to a configurable certificate key spec.
func KeyConfigForPublicKey(pub crypto.PublicKey) (keyType, curve string, bits int, ok bool) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "ecdsa", "p256", 0, true
		case elliptic.P384():
			return "ecdsa", "p384", 0, true
		}
	case *rsa.PublicKey:
		if k.N != nil {
			switch b := k.N.BitLen(); b {
			case 2048, 3072, 4096:
				return "rsa", "", b, true
			}
		}
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return "mldsa44", "", 0, true
		case mldsa.MLDSA65():
			return "mldsa65", "", 0, true
		case mldsa.MLDSA87():
			return "mldsa87", "", 0, true
		}
	}
	return "", "", 0, false
}
