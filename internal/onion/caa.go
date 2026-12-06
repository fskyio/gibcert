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
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefaultInBandCAALifetime is the validity duration of signed in-band CAA
// objects sent during order finalization. RFC 9799 section 6.4 recommends
// expiry not exceed 8 hours in the future.
const DefaultInBandCAALifetime = time.Hour

// CAARecord represents one RFC 8659 / RFC 9799 section 6 CAA record for a
// hidden service.
type CAARecord struct {
	Flags uint8
	Tag   string
	Value string
}

// SignedCAA is the in-band onionCAA object for one .onion domain (RFC 9799
// section 6.4).
type SignedCAA struct {
	// CAA is the descriptor-formatted CAA record set, or nil when the hidden
	// service publishes no CAA records (serialized as JSON null).
	CAA       *string
	Expiry    int64
	Signature string
}

// FormatCAARecords serializes records in the RFC 9799 section 6 hidden service
// descriptor presentation format ("caa" SP flags SP tag SP value), joined by
// newlines. Returns nil when records is empty.
func FormatCAARecords(records []CAARecord) *string {
	if len(records) == 0 {
		return nil
	}
	lines := make([]string, len(records))
	for i, r := range records {
		lines[i] = fmt.Sprintf("caa %d %s %s", r.Flags, r.Tag, formatCAAValue(r.Value))
	}
	s := strings.Join(lines, "\n")
	return &s
}

func formatCAAValue(v string) string {
	// RFC 9799 section 6 / RFC 8659 presentation format quotes the value.
	var b strings.Builder
	b.Grow(len(v) + 2)
	b.WriteByte('"')
	for i := 0; i < len(v); i++ {
		if v[i] == '"' || v[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(v[i])
	}
	b.WriteByte('"')
	return b.String()
}

// SignInBandCAA signs a hidden service's CAA record set (or an empty/null CAA
// set) for inclusion in an ACME finalize request's "onionCAA" field per
// RFC 9799 section 6.4:
//
//	"onion-caa|" || decimal(expiry) || "|" || caa
func SignInBandCAA(key *Key, records []CAARecord, expiry time.Time) (SignedCAA, error) {
	if key == nil {
		return SignedCAA{}, errors.New("onion-caa: nil hidden service key")
	}
	exp := expiry.Unix()
	caa := FormatCAARecords(records)
	caaText := ""
	if caa != nil {
		caaText = *caa
	}
	payload := "onion-caa|" + strconv.FormatInt(exp, 10) + "|" + caaText
	sig, err := key.Sign(rand.Reader, []byte(payload), crypto.Hash(0))
	if err != nil {
		return SignedCAA{}, fmt.Errorf("onion-caa: sign payload: %w", err)
	}
	return SignedCAA{
		CAA:       caa,
		Expiry:    exp,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}
