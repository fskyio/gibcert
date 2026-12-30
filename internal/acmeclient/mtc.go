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
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
)

// Identifiers from draft-ietf-plants-merkle-tree-certs-09. crypto/x509 parses
// Merkle Tree Certificates but knows neither of them.
var (
	// oidMTCProof is id-alg-mtcProof, the signature algorithm of every Merkle
	// Tree Certificate (section 6.2).
	oidMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}
	// oidMTCCertificationAuthority is id-pe-mtcCertificationAuthority-SHA256,
	// the critical extension that marks a Merkle Tree CA (section 5.5).
	oidMTCCertificationAuthority = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}
)

// isMerkleTreeCertificate reports whether cert carries an inclusion proof and
// cosignatures in place of a CA signature.
func isMerkleTreeCertificate(cert *x509.Certificate) bool {
	// x509.Certificate does not expose the OID of an unknown algorithm.
	var outer struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}
	_, err := asn1.Unmarshal(cert.Raw, &outer)
	return err == nil && outer.SignatureAlgorithm.Algorithm.Equal(oidMTCProof)
}

// checkMerkleTreeIssuer checks that ca is the Merkle Tree CA named as the
// issuer of leaf. It does not verify the inclusion proof or the cosignatures:
// a CA key never signs the certificate itself, and which cosigners are needed
// is up to each relying party.
func checkMerkleTreeIssuer(leaf, ca *x509.Certificate) error {
	isMerkleTreeCA := slices.ContainsFunc(ca.Extensions, func(ext pkix.Extension) bool {
		return ext.Critical && ext.Id.Equal(oidMTCCertificationAuthority)
	})
	if !ca.IsCA || !isMerkleTreeCA {
		return errors.New("issuer is not a Merkle Tree CA")
	}
	if !bytes.Equal(leaf.RawIssuer, ca.RawSubject) {
		return errors.New("issuer name does not match the Merkle Tree CA")
	}
	return nil
}
