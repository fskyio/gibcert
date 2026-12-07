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
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestSVCBBuildParseWireRoundTrip(t *testing.T) {
	echBytes := []byte{0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00}
	rdata, err := BuildSVCBRecord(SVCBBuildSpec{
		Priority:      1,
		Target:        ".",
		ALPN:          []string{"h2", "h3"},
		NoDefaultALPN: true,
		Port:          8443,
		IPv4Hints:     []string{"192.0.2.1", "192.0.2.2"},
		IPv6Hints:     []string{"2001:db8::1"},
		ECH:           echBytes,
	})
	if err != nil {
		t.Fatalf("BuildSVCBRecord: %v", err)
	}
	wantECH := base64.StdEncoding.EncodeToString(echBytes)
	want := fmt.Sprintf(`1 . alpn="h2,h3" no-default-alpn port=8443 ipv4hint=192.0.2.1,192.0.2.2 ech=%s ipv6hint=2001:db8::1`, wantECH)
	if rdata != want {
		t.Fatalf("rdata = %q, want %q", rdata, want)
	}

	rec, err := ParseSVCB(rdata)
	if err != nil {
		t.Fatalf("ParseSVCB: %v", err)
	}
	wire, err := rec.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	rec2, err := ParseSVCBWire(wire)
	if err != nil {
		t.Fatalf("ParseSVCBWire: %v", err)
	}
	if rec2.String() != rdata {
		t.Fatalf("roundtrip = %q, want %q", rec2.String(), rdata)
	}

	// RFC 3597 generic syntax must produce identical wire bytes.
	generic := fmt.Sprintf(`\# %d %x`, len(wire), wire)
	rec3, err := ParseSVCB(generic)
	if err != nil {
		t.Fatalf("ParseSVCB generic: %v", err)
	}
	wire3, err := rec3.Wire()
	if err != nil {
		t.Fatalf("Wire generic: %v", err)
	}
	if !bytes.Equal(wire, wire3) {
		t.Fatalf("generic wire mismatch: %x != %x", wire3, wire)
	}
}

func TestSVCBSemanticEquivalence(t *testing.T) {
	// Different param ordering, quoting, and target case must encode identically.
	a, err := gibDNSSemanticRData("HTTPS", `1 ECH.Example.COM. ech="AQIDBA==" ipv4hint=192.0.2.1 alpn="h2,h3"`)
	if err != nil {
		t.Fatalf("parse a: %v", err)
	}
	b, err := gibDNSSemanticRData("TYPE65", `1 ech.example.com. alpn=h2,h3 ipv4hint="192.0.2.1" ech=AQIDBA==`)
	if err != nil {
		t.Fatalf("parse b: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("semantic wire mismatch:\na=%x\nb=%x", a, b)
	}
}

func TestPatchSVCBECH(t *testing.T) {
	// Preserves all non-ech params including hints, unknown keys, and mandatory.
	orig := `1 . mandatory=alpn alpn="h2,h3" ipv4hint=192.0.2.1 ipv6hint=2001:db8::1 key65000="hello world"`
	ech1 := []byte{1, 2, 3, 4}
	patched1, isAlias, err := PatchSVCBECH(orig, ech1)
	if err != nil || isAlias {
		t.Fatalf("PatchSVCBECH add: isAlias=%v err=%v", isAlias, err)
	}
	if !strings.Contains(patched1, `ipv4hint=192.0.2.1`) ||
		!strings.Contains(patched1, `ipv6hint=2001:db8::1`) ||
		!strings.Contains(patched1, `alpn="h2,h3"`) ||
		!strings.Contains(patched1, `mandatory=alpn`) ||
		!strings.Contains(patched1, `key65000="hello world"`) ||
		!strings.Contains(patched1, `ech=AQIDBA==`) {
		t.Fatalf("patched1 = %q", patched1)
	}

	// Subsequent patch replaces ech without duplicating it.
	ech2 := []byte{5, 6, 7, 8}
	patched2, isAlias, err := PatchSVCBECH(patched1, ech2)
	if err != nil || isAlias {
		t.Fatalf("PatchSVCBECH replace: isAlias=%v err=%v", isAlias, err)
	}
	if strings.Contains(patched2, `AQIDBA==`) || !strings.Contains(patched2, `ech=BQYHCA==`) {
		t.Fatalf("patched2 = %q", patched2)
	}
	if !strings.Contains(patched2, `ipv4hint=192.0.2.1`) {
		t.Fatalf("patched2 lost ipv4hint: %q", patched2)
	}

	// AliasMode returns isAlias=true.
	_, isAlias, err = PatchSVCBECH(`0 ech.example.com.`, ech1)
	if err != nil || !isAlias {
		t.Fatalf("AliasMode: isAlias=%v err=%v", isAlias, err)
	}
}

func TestSVCBValidationErrors(t *testing.T) {
	for _, bad := range []string{
		`0 . alpn="h2"`,
		`1 . alpn="h2" alpn="h3"`,
		`1 . no-default-alpn=1`,
		`1 . port=70000`,
		`1 . ipv4hint=2001:db8::1`,
		`1 . ipv6hint=192.0.2.1`,
		`1 . ech=not-base64!!!`,
		`1 . key65535=abc`,
		`1 . mandatory=mandatory`,
		`1 example.com`, // relative target name
	} {
		if _, err := ParseSVCB(bad); err == nil {
			t.Errorf("ParseSVCB(%q) succeeded, want error", bad)
		}
	}
}

func TestSVCBALPNBackslashAndCommaRoundTrip(t *testing.T) {
	built, err := BuildSVCBRecord(SVCBBuildSpec{
		Priority: 1,
		Target:   ".",
		ALPN:     []string{`a\b`, `c,d`, `trail\`},
	})
	if err != nil {
		t.Fatalf("BuildSVCBRecord: %v", err)
	}
	parsed, err := ParseSVCB(built)
	if err != nil {
		t.Fatalf("ParseSVCB(%s): %v", built, err)
	}
	if got := parsed.String(); got != built {
		t.Fatalf("round-trip mismatch:\n got: %s\nwant: %s", got, built)
	}
}
