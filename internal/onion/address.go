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
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

const (
	v3Version        = byte(0x03)
	v3ChecksumPrefix = ".onion checksum"
	v3EncodedLen     = 56
	v2EncodedLen     = 16
	v3RawLen         = 35 // 32-byte Ed25519 pubkey + 2-byte checksum + 1-byte version
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// ParsedName holds the validated parts of a Tor v3 .onion domain name.
type ParsedName struct {
	// Root is the canonical lowercase "<56-char-v3>.onion" address.
	Root string
	// PublicKey is the 32-byte Ed25519 public key embedded in Root.
	PublicKey ed25519.PublicKey
	// Wildcard reports whether the input had a leading "*." wildcard label.
	Wildcard bool
}

// IsOnionName reports whether name is in the .onion special-use TLD (RFC 7686).
// Matching is case-insensitive and ignores a single trailing dot.
func IsOnionName(name string) bool {
	s := strings.ToLower(strings.TrimSuffix(name, "."))
	return s == "onion" || strings.HasSuffix(s, ".onion")
}

// ParseName validates a Tor v3 .onion domain name (optionally with subdomain
// labels and/or a single leading wildcard label) per RFC 9799 section 2 and
// the Tor v3 rendezvous specification. Tor v2 addresses are rejected.
func ParseName(name string) (ParsedName, error) {
	if name == "" {
		return ParsedName{}, errors.New("empty .onion name")
	}
	if strings.HasSuffix(name, ".") {
		return ParsedName{}, fmt.Errorf("%q: trailing dot is not permitted in .onion identifier", name)
	}
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".onion") {
		return ParsedName{}, fmt.Errorf("%q: not a .onion domain", name)
	}

	wildcard := false
	rest := lower
	if strings.HasPrefix(rest, "*.") {
		wildcard = true
		rest = rest[2:]
	}
	if strings.Contains(rest, "*") {
		return ParsedName{}, fmt.Errorf("%q: invalid wildcard position", name)
	}
	if !strings.HasSuffix(rest, ".onion") {
		return ParsedName{}, fmt.Errorf("%q: missing .onion address label", name)
	}

	withoutTLD := strings.TrimSuffix(rest, ".onion")
	if withoutTLD == "" {
		return ParsedName{}, fmt.Errorf("%q: missing .onion address label", name)
	}
	labels := strings.Split(withoutTLD, ".")
	for _, label := range labels {
		if !validLabel(label) {
			return ParsedName{}, fmt.Errorf("%q: invalid label %q", name, label)
		}
	}

	addrLabel := labels[len(labels)-1]
	if len(addrLabel) == v2EncodedLen {
		return ParsedName{}, fmt.Errorf("%q: Tor v2 .onion addresses are not supported (RFC 9799 requires v3)", name)
	}
	if len(addrLabel) != v3EncodedLen {
		return ParsedName{}, fmt.Errorf("%q: invalid Tor v3 .onion address length %d (want %d)", name, len(addrLabel), v3EncodedLen)
	}

	raw, err := base32NoPad.DecodeString(strings.ToUpper(addrLabel))
	if err != nil || len(raw) != v3RawLen {
		return ParsedName{}, fmt.Errorf("%q: invalid base32 encoding in Tor v3 .onion address", name)
	}
	pub := raw[:ed25519.PublicKeySize]
	checksum := raw[ed25519.PublicKeySize : ed25519.PublicKeySize+2]
	version := raw[ed25519.PublicKeySize+2]
	if version != v3Version {
		return ParsedName{}, fmt.Errorf("%q: unsupported .onion version %d (want %d)", name, version, v3Version)
	}

	wantChecksum := v3Checksum(pub, version)
	if !bytes.Equal(checksum, wantChecksum[:]) {
		return ParsedName{}, fmt.Errorf("%q: invalid Tor v3 .onion checksum", name)
	}

	pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubCopy, pub)
	return ParsedName{
		Root:      addrLabel + ".onion",
		PublicKey: pubCopy,
		Wildcard:  wildcard,
	}, nil
}

// Root returns the canonical lowercase "<56-char-v3>.onion" root address for a
// valid Tor v3 .onion name (stripping any wildcard and subdomain labels).
func Root(name string) (string, error) {
	parsed, err := ParseName(name)
	if err != nil {
		return "", err
	}
	return parsed.Root, nil
}

// AddressFromPublicKey derives the canonical lowercase Tor v3 .onion hostname
// from a 32-byte Ed25519 public key.
func AddressFromPublicKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid Ed25519 public key length %d", len(pub))
	}
	cs := v3Checksum(pub, v3Version)
	var raw [v3RawLen]byte
	copy(raw[:32], pub)
	raw[32] = cs[0]
	raw[33] = cs[1]
	raw[34] = v3Version
	return strings.ToLower(base32NoPad.EncodeToString(raw[:])) + ".onion", nil
}

func v3Checksum(pub []byte, version byte) [2]byte {
	var buf [len(v3ChecksumPrefix) + ed25519.PublicKeySize + 1]byte
	n := copy(buf[:], v3ChecksumPrefix)
	n += copy(buf[n:], pub)
	buf[n] = version
	sum := sha3.Sum256(buf[:])
	return [2]byte{sum[0], sum[1]}
}

func validLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}
