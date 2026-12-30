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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"gitfield.org/fsky/gibcert/internal/config"
)

func GenerateAccountKey() (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func GenerateKey(spec config.KeySpec) (crypto.Signer, error) {
	switch spec.Type {
	case "", "ecdsa":
		curve := elliptic.P384()
		if spec.Curve == "p256" {
			curve = elliptic.P256()
		}
		return ecdsa.GenerateKey(curve, rand.Reader)
	case "rsa":
		bits := spec.Bits
		if bits == 0 {
			bits = 3072
		}
		return rsa.GenerateKey(rand.Reader, bits)
	case "mldsa44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, fmt.Errorf("unsupported key type %q", spec.Type)
}

// KeyMatchesSpec reports whether pub matches the algorithm and parameters
// requested by spec.
func KeyMatchesSpec(pub crypto.PublicKey, spec config.KeySpec) bool {
	switch spec.Type {
	case "", "ecdsa":
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		want := elliptic.P384()
		if spec.Curve == "p256" {
			want = elliptic.P256()
		}
		return k.Curve == want
	case "rsa":
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		want := spec.Bits
		if want == 0 {
			want = 3072
		}
		return k.N.BitLen() == want
	case "mldsa44":
		k, ok := pub.(*mldsa.PublicKey)
		return ok && k.Parameters() == mldsa.MLDSA44()
	case "mldsa65":
		k, ok := pub.(*mldsa.PublicKey)
		return ok && k.Parameters() == mldsa.MLDSA65()
	case "mldsa87":
		k, ok := pub.(*mldsa.PublicKey)
		return ok && k.Parameters() == mldsa.MLDSA87()
	default:
		return false
	}
}

// EncodeKey returns key as PKCS#8 PEM.
func EncodeKey(key crypto.Signer) ([]byte, error) {
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}

func WriteKey(path string, key crypto.Signer) error {
	pemBytes, err := EncodeKey(key)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, pemBytes, 0o600)
}

func ReadKey(path string) (crypto.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseKey(raw, path)
}

// parseKey parses the first private key in raw. Errors call its source path.
func parseKey(raw []byte, path string) (crypto.Signer, error) {
	var block *pem.Block
	rest := raw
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
		return nil, fmt.Errorf("no PEM private key block in %s", path)
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("key does not implement crypto.Signer")
		}
		return signer, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("parse private key in %s: unsupported key encoding", path)
}

// CredentialPath returns one certification path of a PEM credential list
// (draft-ietf-tls-trust-anchor-ids-08 section 7.5): the serialized property
// list, which is encoded as empty if there is none, then the certificates.
func CredentialPath(properties, chainPEM []byte) []byte {
	if len(properties) == 0 {
		properties = []byte{0, 0}
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties}), chainPEM...)
}

// ReadCredentialList returns the PEM credential list of a stored certificate.
// Imported certificates and those issued by older versions have none stored, so
// theirs is the full chain without properties.
func ReadCredentialList(paths CertPaths) ([]byte, error) {
	list, err := os.ReadFile(paths.CredentialList)
	if !errors.Is(err, os.ErrNotExist) {
		return list, err
	}
	fullchain, err := os.ReadFile(paths.Fullchain)
	if err != nil {
		return nil, err
	}
	return CredentialPath(nil, fullchain), nil
}

// EncodeCerts returns DER certificates as concatenated PEM.
func EncodeCerts(chain ...[]byte) []byte {
	var out []byte
	for _, der := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}

// DecodeCerts returns the certificates in data as DER, skipping any other PEM
// blocks.
func DecodeCerts(data []byte) [][]byte {
	var ders [][]byte
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return ders
		}
		if block.Type == "CERTIFICATE" {
			ders = append(ders, block.Bytes)
		}
	}
}

func WriteSingleCertDER(path string, der []byte, mode os.FileMode) error {
	return writeFileAtomic(path, EncodeCerts(der), mode)
}
