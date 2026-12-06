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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
)

const (
	minNonceBytes       = 8  // RFC 9799 section 3.2: at least 64 bits of entropy
	applicantNonceBytes = 16 // 128 bits of client entropy
)

var (
	// RFC 8410 section 3: id-Ed25519 (no AlgorithmIdentifier parameters).
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}

	// RFC 9799 section 3.2 / CA/B Forum Baseline Requirements Appendix B.2.b:
	//   cabf OBJECT IDENTIFIER ::= { 2 23 140 }
	//   cabf-caSigningNonce        ::= { cabf 41 }
	//   cabf-applicantSigningNonce ::= { cabf 42 }
	oidCABFCASigningNonce        = asn1.ObjectIdentifier{2, 23, 140, 41}
	oidCABFApplicantSigningNonce = asn1.ObjectIdentifier{2, 23, 140, 42}
)

type ed25519AlgID struct {
	Algorithm asn1.ObjectIdentifier
}

type ed25519SPKI struct {
	Algorithm ed25519AlgID
	PublicKey asn1.BitString
}

type pkcs10OctetStringAttr struct {
	Type   asn1.ObjectIdentifier
	Values [][]byte `asn1:"set"`
}

type onionTBSCSR struct {
	Version    int
	Subject    asn1.RawValue
	PublicKey  ed25519SPKI
	Attributes []pkcs10OctetStringAttr `asn1:"tag:0"`
}

type onionCSR struct {
	TBS       asn1.RawValue
	SigAlg    ed25519AlgID
	Signature asn1.BitString
}

// BuildChallengeCSR constructs a DER-encoded PKCS#10 CSR for the RFC 9799
// onion-csr-01 challenge, carrying the CA-provided caSigningNonce and a fresh
// 128-bit applicantSigningNonce as PKCS#10 OCTET STRING attributes and signed
// by the .onion service's Ed25519 identity key.
func BuildChallengeCSR(key *Key, caNonceB64 string) ([]byte, error) {
	if key == nil {
		return nil, errors.New("onion-csr-01: nil hidden service key")
	}
	if caNonceB64 == "" {
		return nil, errors.New("onion-csr-01: challenge missing nonce")
	}
	caNonce, err := base64.StdEncoding.DecodeString(caNonceB64)
	if err != nil {
		return nil, fmt.Errorf("onion-csr-01: decode challenge nonce: %w", err)
	}
	if len(caNonce) < minNonceBytes {
		return nil, fmt.Errorf("onion-csr-01: challenge nonce has %d bytes, want at least %d", len(caNonce), minNonceBytes)
	}

	applicantNonce := make([]byte, applicantNonceBytes)
	if _, err := rand.Read(applicantNonce); err != nil {
		return nil, fmt.Errorf("onion-csr-01: generate applicant nonce: %w", err)
	}

	return buildChallengeCSRWithNonces(key, caNonce, applicantNonce)
}

func buildChallengeCSRWithNonces(key *Key, caNonce, applicantNonce []byte) ([]byte, error) {
	pub := key.PublicKeyBytes()
	tbs := onionTBSCSR{
		Version: 0, // PKCS#10 v1 (RFC 2986)
		Subject: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true},
		PublicKey: ed25519SPKI{
			Algorithm: ed25519AlgID{Algorithm: oidEd25519},
			PublicKey: asn1.BitString{Bytes: pub, BitLength: len(pub) * 8},
		},
		Attributes: []pkcs10OctetStringAttr{
			{Type: oidCABFCASigningNonce, Values: [][]byte{caNonce}},
			{Type: oidCABFApplicantSigningNonce, Values: [][]byte{applicantNonce}},
		},
	}

	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, fmt.Errorf("onion-csr-01: marshal CertificationRequestInfo: %w", err)
	}

	sig, err := key.Sign(rand.Reader, tbsDER, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("onion-csr-01: sign CSR: %w", err)
	}

	csrDER, err := asn1.Marshal(onionCSR{
		TBS:       asn1.RawValue{FullBytes: tbsDER},
		SigAlg:    ed25519AlgID{Algorithm: oidEd25519},
		Signature: asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	})
	if err != nil {
		return nil, fmt.Errorf("onion-csr-01: marshal CertificationRequest: %w", err)
	}

	parsed, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("onion-csr-01: verify generated CSR structure: %w", err)
	}
	if err := parsed.CheckSignature(); err != nil {
		return nil, fmt.Errorf("onion-csr-01: verify generated CSR signature: %w", err)
	}
	return csrDER, nil
}
