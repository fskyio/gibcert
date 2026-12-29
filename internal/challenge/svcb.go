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
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// RFC 9460 / RFC 9461 / RFC 9848 SvcParamKey numbers.
const (
	SVCBKeyMandatory     uint16 = 0
	SVCBKeyALPN          uint16 = 1
	SVCBKeyNoDefaultALPN uint16 = 2
	SVCBKeyPort          uint16 = 3
	SVCBKeyIPv4Hint      uint16 = 4
	SVCBKeyECH           uint16 = 5
	SVCBKeyIPv6Hint      uint16 = 6
	SVCBKeyDoHPath       uint16 = 7
)

// SVCBParam is one SvcParam entry in wire value form.
type SVCBParam struct {
	Key   uint16
	Value []byte
}

// SVCBRecord is a parsed RFC 9460 SVCB or HTTPS resource record RDATA.
type SVCBRecord struct {
	Priority uint16
	Target   string // absolute DNS presentation name (e.g. "." or "ech.example.com.")
	Params   []SVCBParam
}

// SVCBBuildSpec describes a ServiceMode SVCB/HTTPS record constructed from config.
type SVCBBuildSpec struct {
	Priority      uint16
	Target        string
	ALPN          []string
	NoDefaultALPN bool
	Port          uint16
	IPv4Hints     []string
	IPv6Hints     []string
	ECH           []byte
}

// BuildSVCBRecord builds canonical presentation RDATA for a ServiceMode
// HTTPS or SVCB record.
func BuildSVCBRecord(spec SVCBBuildSpec) (string, error) {
	if spec.Priority == 0 {
		return "", fmt.Errorf("svcb: ServiceMode priority must be in 1..65535")
	}
	target := spec.Target
	if target == "" {
		target = "."
	} else {
		target = ensureDot(target)
	}
	if _, err := parseGibDNSName(target); err != nil {
		return "", fmt.Errorf("svcb: target %q: %w", spec.Target, err)
	}
	rec := &SVCBRecord{
		Priority: spec.Priority,
		Target:   target,
	}
	if len(spec.ALPN) > 0 {
		var wire []byte
		for _, proto := range spec.ALPN {
			if len(proto) == 0 || len(proto) > 255 {
				return "", fmt.Errorf("svcb: alpn %q: length must be 1..255", proto)
			}
			wire = append(wire, byte(len(proto)))
			wire = append(wire, proto...)
		}
		rec.SetParam(SVCBKeyALPN, wire)
	}
	if spec.NoDefaultALPN {
		rec.SetParam(SVCBKeyNoDefaultALPN, nil)
	}
	if spec.Port != 0 {
		var buf [2]byte
		binary.BigEndian.PutUint16(buf[:], spec.Port)
		rec.SetParam(SVCBKeyPort, buf[:])
	}
	if len(spec.IPv4Hints) > 0 {
		var wire []byte
		for _, s := range spec.IPv4Hints {
			addr, err := netip.ParseAddr(s)
			if err != nil || !addr.Is4() {
				return "", fmt.Errorf("svcb: invalid ipv4hint %q", s)
			}
			a4 := addr.As4()
			wire = append(wire, a4[:]...)
		}
		rec.SetParam(SVCBKeyIPv4Hint, wire)
	}
	if len(spec.ECH) > 0 {
		rec.SetParam(SVCBKeyECH, append([]byte(nil), spec.ECH...))
	}
	if len(spec.IPv6Hints) > 0 {
		var wire []byte
		for _, s := range spec.IPv6Hints {
			addr, err := netip.ParseAddr(s)
			if err != nil || !addr.Is6() || addr.Is4In6() {
				return "", fmt.Errorf("svcb: invalid ipv6hint %q", s)
			}
			a16 := addr.As16()
			wire = append(wire, a16[:]...)
		}
		rec.SetParam(SVCBKeyIPv6Hint, wire)
	}
	return rec.String(), nil
}

// PatchSVCBECH parses an existing HTTPS or SVCB record (presentation or RFC 3597
// generic syntax), preserves all existing fields and SvcParams, and sets or
// replaces the ech SvcParam with echConfigList. For AliasMode records
// (priority 0), it returns isAlias=true without modifying the record.
func PatchSVCBECH(rdata string, echConfigList []byte) (patched string, isAlias bool, err error) {
	if len(echConfigList) == 0 {
		return "", false, fmt.Errorf("svcb: empty ECHConfigList")
	}
	rec, err := ParseSVCB(rdata)
	if err != nil {
		return "", false, err
	}
	if rec.Priority == 0 {
		return "", true, nil
	}
	rec.SetParam(SVCBKeyECH, append([]byte(nil), echConfigList...))
	return rec.String(), false, nil
}

// SetParam inserts or replaces key in rec.Params while maintaining ascending
// SvcParamKey order.
func (r *SVCBRecord) SetParam(key uint16, value []byte) {
	cp := append([]byte(nil), value...)
	for i := range r.Params {
		if r.Params[i].Key == key {
			r.Params[i].Value = cp
			return
		}
	}
	r.Params = append(r.Params, SVCBParam{Key: key, Value: cp})
	slices.SortFunc(r.Params, func(a, b SVCBParam) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
}

// Wire encodes r into canonical RFC 9460 wire format.
func (r *SVCBRecord) Wire() ([]byte, error) {
	if r.Priority == 0 && len(r.Params) > 0 {
		return nil, fmt.Errorf("svcb: AliasMode record (priority 0) must not carry SvcParams")
	}
	targetWire, err := parseGibDNSName(r.Target)
	if err != nil {
		return nil, fmt.Errorf("svcb: target: %w", err)
	}
	params := append([]SVCBParam(nil), r.Params...)
	slices.SortFunc(params, func(a, b SVCBParam) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	var out []byte
	out = binary.BigEndian.AppendUint16(out, r.Priority)
	out = append(out, targetWire...)
	for i, p := range params {
		if i > 0 && params[i-1].Key == p.Key {
			return nil, fmt.Errorf("svcb: duplicate SvcParam key %d", p.Key)
		}
		if p.Key == 65535 {
			return nil, fmt.Errorf("svcb: reserved SvcParam key 65535")
		}
		if len(p.Value) > 65535 {
			return nil, fmt.Errorf("svcb: SvcParam %d value exceeds 65535 bytes", p.Key)
		}
		if err := validateSVCBParamWire(p.Key, p.Value); err != nil {
			return nil, err
		}
		out = binary.BigEndian.AppendUint16(out, p.Key)
		out = binary.BigEndian.AppendUint16(out, uint16(len(p.Value)))
		out = append(out, p.Value...)
	}
	return out, nil
}

// String renders r into canonical RFC 9460 presentation format.
func (r *SVCBRecord) String() string {
	return r.format(false)
}

// powerDNSString renders r in the presentation format expected by PowerDNS
// Authoritative Server's strict zone PATCH parser: unquoted simple alpn values
// (e.g. alpn=h2,h3) and quoted ech base64 values (e.g. ech="...").
func (r *SVCBRecord) powerDNSString() string {
	return r.format(true)
}

func (r *SVCBRecord) format(powerDNS bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s", r.Priority, r.Target)
	params := append([]SVCBParam(nil), r.Params...)
	slices.SortFunc(params, func(a, b SVCBParam) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	for _, p := range params {
		b.WriteByte(' ')
		if powerDNS {
			b.WriteString(formatPowerDNSSVCBParam(p))
		} else {
			b.WriteString(formatSVCBParam(p))
		}
	}
	return b.String()
}

// ParseSVCB parses an HTTPS or SVCB record from RFC 9460 presentation syntax
// or RFC 3597 generic RDATA syntax.
func ParseSVCB(presentation string) (*SVCBRecord, error) {
	if presentation == "" || strings.TrimSpace(presentation) != presentation ||
		strings.ContainsAny(presentation, "\r\n\x00") {
		return nil, fmt.Errorf("svcb: rdata has forbidden whitespace or control characters")
	}
	if strings.HasPrefix(presentation, `\#`) {
		wire, err := parseGibDNSGenericRData(presentation)
		if err != nil {
			return nil, err
		}
		return ParseSVCBWire(wire)
	}
	tokens, err := tokenizeSVCB(presentation)
	if err != nil {
		return nil, err
	}
	if len(tokens) < 2 {
		return nil, fmt.Errorf("svcb: require priority and target")
	}
	prio, err := strconv.ParseUint(tokens[0], 10, 16)
	if err != nil {
		return nil, fmt.Errorf("svcb: invalid priority %q", tokens[0])
	}
	target := tokens[1]
	if _, err := parseGibDNSName(target); err != nil {
		return nil, fmt.Errorf("svcb: target %q: %w", target, err)
	}
	rec := &SVCBRecord{
		Priority: uint16(prio),
		Target:   target,
	}
	if rec.Priority == 0 && len(tokens) > 2 {
		return nil, fmt.Errorf("svcb: AliasMode record (priority 0) must not carry SvcParams")
	}
	seen := make(map[uint16]bool, len(tokens)-2)
	for _, tok := range tokens[2:] {
		p, err := parseSVCBParamToken(tok)
		if err != nil {
			return nil, err
		}
		if seen[p.Key] {
			return nil, fmt.Errorf("svcb: duplicate SvcParam key %d", p.Key)
		}
		seen[p.Key] = true
		rec.Params = append(rec.Params, p)
	}
	slices.SortFunc(rec.Params, func(a, b SVCBParam) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	return rec, nil
}

// ParseSVCBWire parses RFC 9460 wire-format SVCB/HTTPS RDATA.
func ParseSVCBWire(wire []byte) (*SVCBRecord, error) {
	if len(wire) < 3 {
		return nil, fmt.Errorf("svcb: wire rdata is too short")
	}
	prio := binary.BigEndian.Uint16(wire[0:2])
	target, offset, err := unpackGibDNSWireName(wire, 2)
	if err != nil {
		return nil, fmt.Errorf("svcb: wire target: %w", err)
	}
	rec := &SVCBRecord{Priority: prio, Target: target}
	if prio == 0 && offset < len(wire) {
		return nil, fmt.Errorf("svcb: AliasMode wire rdata contains SvcParams")
	}
	var lastKey uint16
	hasKey := false
	for offset < len(wire) {
		if offset+4 > len(wire) {
			return nil, fmt.Errorf("svcb: truncated SvcParam header")
		}
		key := binary.BigEndian.Uint16(wire[offset : offset+2])
		valLen := int(binary.BigEndian.Uint16(wire[offset+2 : offset+4]))
		offset += 4
		if offset+valLen > len(wire) {
			return nil, fmt.Errorf("svcb: truncated SvcParam %d value", key)
		}
		if key == 65535 {
			return nil, fmt.Errorf("svcb: reserved SvcParam key 65535")
		}
		if hasKey && key <= lastKey {
			return nil, fmt.Errorf("svcb: SvcParam keys are not in strictly increasing order")
		}
		hasKey = true
		lastKey = key
		val := append([]byte(nil), wire[offset:offset+valLen]...)
		offset += valLen
		if err := validateSVCBParamWire(key, val); err != nil {
			return nil, err
		}
		rec.Params = append(rec.Params, SVCBParam{Key: key, Value: val})
	}
	return rec, nil
}

func parseGibDNSSVCBRData(presentation string) ([]byte, error) {
	rec, err := ParseSVCB(presentation)
	if err != nil {
		return nil, err
	}
	return rec.Wire()
}

func validateSVCBWire(wire []byte) error {
	_, err := ParseSVCBWire(wire)
	return err
}

func unpackGibDNSWireName(wire []byte, offset int) (string, int, error) {
	if offset >= len(wire) {
		return "", 0, fmt.Errorf("truncated wire name")
	}
	if wire[offset] == 0 {
		return ".", offset + 1, nil
	}
	var b strings.Builder
	start := offset
	for {
		if offset >= len(wire) {
			return "", 0, fmt.Errorf("unterminated wire name")
		}
		length := int(wire[offset])
		offset++
		if length == 0 {
			break
		}
		if length > 63 {
			return "", 0, fmt.Errorf("invalid label length or compression pointer")
		}
		if offset+length > len(wire) {
			return "", 0, fmt.Errorf("truncated label")
		}
		for _, c := range wire[offset : offset+length] {
			switch {
			case c == '.' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c <= 0x20 || c >= 0x7f:
				fmt.Fprintf(&b, "\\%03d", c)
			case c >= 'A' && c <= 'Z':
				b.WriteByte(c + ('a' - 'A'))
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('.')
		offset += length
		if offset-start > 255 {
			return "", 0, fmt.Errorf("wire name exceeds 255 octets")
		}
	}
	return b.String(), offset, nil
}

// tokenizeSVCB splits presentation RDATA on unquoted whitespace while keeping
// quoted values (e.g. alpn="h2,h3" or key65000="a b") intact within one token.
func tokenizeSVCB(s string) ([]string, error) {
	var tokens []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		inQuote := false
		for i < len(s) {
			c := s[i]
			if c == '\\' {
				i += 2
				if i > len(s) {
					return nil, fmt.Errorf("svcb: incomplete escape")
				}
				continue
			}
			if c == '"' {
				inQuote = !inQuote
				i++
				continue
			}
			if !inQuote && (c == ' ' || c == '\t') {
				break
			}
			i++
		}
		if inQuote {
			return nil, fmt.Errorf("svcb: unterminated quoted string")
		}
		tokens = append(tokens, s[start:i])
	}
	return tokens, nil
}

func parseSVCBParamToken(tok string) (SVCBParam, error) {
	keyStr, rawVal, hasEq := strings.Cut(tok, "=")
	key, err := parseSVCBKeyName(keyStr)
	if err != nil {
		return SVCBParam{}, err
	}
	if !hasEq {
		switch key {
		case SVCBKeyNoDefaultALPN:
			return SVCBParam{Key: key}, nil
		case SVCBKeyMandatory, SVCBKeyALPN, SVCBKeyPort, SVCBKeyIPv4Hint, SVCBKeyECH, SVCBKeyIPv6Hint, SVCBKeyDoHPath:
			return SVCBParam{}, fmt.Errorf("svcb: %s requires a value", keyStr)
		default:
			return SVCBParam{Key: key}, nil
		}
	}
	valBytes, err := unquoteSVCBValue(rawVal)
	if err != nil {
		return SVCBParam{}, fmt.Errorf("svcb: %s: %w", keyStr, err)
	}
	valStr := string(valBytes)
	switch key {
	case SVCBKeyMandatory:
		wire, err := encodeSVCBMandatory(valStr)
		return SVCBParam{Key: key, Value: wire}, err
	case SVCBKeyALPN:
		wire, err := encodeSVCBALPN(valBytes)
		return SVCBParam{Key: key, Value: wire}, err
	case SVCBKeyNoDefaultALPN:
		return SVCBParam{}, fmt.Errorf("svcb: no-default-alpn must not have a value")
	case SVCBKeyPort:
		n, err := strconv.ParseUint(valStr, 10, 16)
		if err != nil {
			return SVCBParam{}, fmt.Errorf("svcb: invalid port %q", valStr)
		}
		var buf [2]byte
		binary.BigEndian.PutUint16(buf[:], uint16(n))
		return SVCBParam{Key: key, Value: buf[:]}, nil
	case SVCBKeyIPv4Hint:
		wire, err := encodeSVCBIPv4Hint(valStr)
		return SVCBParam{Key: key, Value: wire}, err
	case SVCBKeyECH:
		raw, err := base64.StdEncoding.DecodeString(valStr)
		if err != nil || len(raw) == 0 {
			return SVCBParam{}, fmt.Errorf("svcb: invalid ech base64 value")
		}
		return SVCBParam{Key: key, Value: raw}, nil
	case SVCBKeyIPv6Hint:
		wire, err := encodeSVCBIPv6Hint(valStr)
		return SVCBParam{Key: key, Value: wire}, err
	case SVCBKeyDoHPath:
		if len(valBytes) == 0 {
			return SVCBParam{}, fmt.Errorf("svcb: dohpath must not be empty")
		}
		return SVCBParam{Key: key, Value: valBytes}, nil
	default:
		if len(valBytes) > 65535 {
			return SVCBParam{}, fmt.Errorf("svcb: %s value exceeds 65535 bytes", keyStr)
		}
		return SVCBParam{Key: key, Value: valBytes}, nil
	}
}

func parseSVCBKeyName(name string) (uint16, error) {
	switch name {
	case "mandatory":
		return SVCBKeyMandatory, nil
	case "alpn":
		return SVCBKeyALPN, nil
	case "no-default-alpn":
		return SVCBKeyNoDefaultALPN, nil
	case "port":
		return SVCBKeyPort, nil
	case "ipv4hint":
		return SVCBKeyIPv4Hint, nil
	case "ech":
		return SVCBKeyECH, nil
	case "ipv6hint":
		return SVCBKeyIPv6Hint, nil
	case "dohpath":
		return SVCBKeyDoHPath, nil
	}
	if strings.HasPrefix(name, "key") && len(name) > 3 {
		digits := name[3:]
		if len(digits) > 1 && digits[0] == '0' {
			return 0, fmt.Errorf("svcb: key %q has leading zero", name)
		}
		n, err := strconv.ParseUint(digits, 10, 16)
		if err != nil || n == 65535 {
			return 0, fmt.Errorf("svcb: invalid key %q", name)
		}
		return uint16(n), nil
	}
	return 0, fmt.Errorf("svcb: unknown SvcParam key %q", name)
}

func svcbKeyName(key uint16) string {
	switch key {
	case SVCBKeyMandatory:
		return "mandatory"
	case SVCBKeyALPN:
		return "alpn"
	case SVCBKeyNoDefaultALPN:
		return "no-default-alpn"
	case SVCBKeyPort:
		return "port"
	case SVCBKeyIPv4Hint:
		return "ipv4hint"
	case SVCBKeyECH:
		return "ech"
	case SVCBKeyIPv6Hint:
		return "ipv6hint"
	case SVCBKeyDoHPath:
		return "dohpath"
	default:
		return fmt.Sprintf("key%d", key)
	}
}

// unquoteSVCBValue decodes a presentation character-string (quoted or unquoted),
// processing standard DNS backslash escapes (\X and \DDD).
func unquoteSVCBValue(raw string) ([]byte, error) {
	if raw == "" {
		return nil, fmt.Errorf("empty value")
	}
	quoted := false
	if raw[0] == '"' {
		if len(raw) < 2 || raw[len(raw)-1] != '"' {
			return nil, fmt.Errorf("unterminated quoted value")
		}
		raw = raw[1 : len(raw)-1]
		quoted = true
	}
	var out []byte
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if !quoted && b == '"' {
			return nil, fmt.Errorf("unexpected quote inside unquoted value")
		}
		if b == '\\' {
			i++
			if i >= len(raw) {
				return nil, fmt.Errorf("incomplete escape")
			}
			b = raw[i]
			if isASCIIDigit(b) {
				if i+2 >= len(raw) || !isASCIIDigit(raw[i+1]) || !isASCIIDigit(raw[i+2]) {
					return nil, fmt.Errorf("incomplete decimal escape")
				}
				v := int(b-'0')*100 + int(raw[i+1]-'0')*10 + int(raw[i+2]-'0')
				if v > 255 {
					return nil, fmt.Errorf("decimal escape above 255")
				}
				b = byte(v)
				i += 2
			}
		}
		out = append(out, b)
	}
	return out, nil
}

func encodeSVCBMandatory(val string) ([]byte, error) {
	if val == "" {
		return nil, fmt.Errorf("svcb: mandatory must list at least one key")
	}
	parts := strings.Split(val, ",")
	keys := make([]uint16, 0, len(parts))
	seen := make(map[uint16]bool, len(parts))
	for _, part := range parts {
		k, err := parseSVCBKeyName(part)
		if err != nil {
			return nil, err
		}
		if k == SVCBKeyMandatory {
			return nil, fmt.Errorf("svcb: mandatory must not list mandatory")
		}
		if seen[k] {
			return nil, fmt.Errorf("svcb: mandatory contains duplicate key %q", part)
		}
		seen[k] = true
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]byte, 0, len(keys)*2)
	for _, k := range keys {
		out = binary.BigEndian.AppendUint16(out, k)
	}
	return out, nil
}

// encodeSVCBALPN splits a character-string-decoded value-list on unescaped
// commas (RFC 9460 Appendix A.1).
func encodeSVCBALPN(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("svcb: alpn must not be empty")
	}
	var out []byte
	var cur []byte
	flush := func() error {
		if len(cur) == 0 || len(cur) > 255 {
			return fmt.Errorf("svcb: invalid alpn protocol length %d", len(cur))
		}
		out = append(out, byte(len(cur)))
		out = append(out, cur...)
		cur = cur[:0]
		return nil
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b == '\\' {
			i++
			if i >= len(raw) {
				return nil, fmt.Errorf("svcb: alpn has incomplete escape")
			}
			cur = append(cur, raw[i])
			continue
		}
		if b == ',' {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		cur = append(cur, b)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func encodeSVCBIPv4Hint(val string) ([]byte, error) {
	if val == "" {
		return nil, fmt.Errorf("svcb: ipv4hint must not be empty")
	}
	var out []byte
	for _, part := range strings.Split(val, ",") {
		addr, err := netip.ParseAddr(part)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("svcb: invalid ipv4hint %q", part)
		}
		a4 := addr.As4()
		out = append(out, a4[:]...)
	}
	return out, nil
}

func encodeSVCBIPv6Hint(val string) ([]byte, error) {
	if val == "" {
		return nil, fmt.Errorf("svcb: ipv6hint must not be empty")
	}
	var out []byte
	for _, part := range strings.Split(val, ",") {
		addr, err := netip.ParseAddr(part)
		if err != nil || !addr.Is6() || addr.Is4In6() {
			return nil, fmt.Errorf("svcb: invalid ipv6hint %q", part)
		}
		a16 := addr.As16()
		out = append(out, a16[:]...)
	}
	return out, nil
}

func validateSVCBParamWire(key uint16, val []byte) error {
	switch key {
	case SVCBKeyMandatory:
		if len(val) == 0 || len(val)%2 != 0 {
			return fmt.Errorf("svcb: invalid mandatory wire length %d", len(val))
		}
		var prev uint16
		for i := 0; i < len(val); i += 2 {
			k := binary.BigEndian.Uint16(val[i : i+2])
			if k == SVCBKeyMandatory || k == 65535 {
				return fmt.Errorf("svcb: invalid key %d in mandatory", k)
			}
			if i > 0 && k <= prev {
				return fmt.Errorf("svcb: mandatory keys not strictly increasing")
			}
			prev = k
		}
	case SVCBKeyALPN:
		if len(val) == 0 {
			return fmt.Errorf("svcb: empty alpn wire value")
		}
		for off := 0; off < len(val); {
			n := int(val[off])
			off++
			if n == 0 || off+n > len(val) {
				return fmt.Errorf("svcb: malformed alpn wire value")
			}
			off += n
		}
	case SVCBKeyNoDefaultALPN:
		if len(val) != 0 {
			return fmt.Errorf("svcb: no-default-alpn must have zero-length wire value")
		}
	case SVCBKeyPort:
		if len(val) != 2 {
			return fmt.Errorf("svcb: port must have 2-byte wire value")
		}
	case SVCBKeyIPv4Hint:
		if len(val) == 0 || len(val)%4 != 0 {
			return fmt.Errorf("svcb: invalid ipv4hint wire length %d", len(val))
		}
	case SVCBKeyECH:
		if len(val) == 0 {
			return fmt.Errorf("svcb: empty ech wire value")
		}
	case SVCBKeyIPv6Hint:
		if len(val) == 0 || len(val)%16 != 0 {
			return fmt.Errorf("svcb: invalid ipv6hint wire length %d", len(val))
		}
	case SVCBKeyDoHPath:
		if len(val) == 0 {
			return fmt.Errorf("svcb: empty dohpath wire value")
		}
	}
	return nil
}

func formatSVCBParam(p SVCBParam) string {
	name := svcbKeyName(p.Key)
	switch p.Key {
	case SVCBKeyMandatory:
		parts := make([]string, 0, len(p.Value)/2)
		for i := 0; i+1 < len(p.Value); i += 2 {
			parts = append(parts, svcbKeyName(binary.BigEndian.Uint16(p.Value[i:i+2])))
		}
		return name + "=" + strings.Join(parts, ",")
	case SVCBKeyALPN:
		var b strings.Builder
		b.WriteString(`alpn="`)
		first := true
		for off := 0; off < len(p.Value); {
			n := int(p.Value[off])
			off++
			if off+n > len(p.Value) {
				break
			}
			if !first {
				b.WriteByte(',')
			}
			first = false
			for _, c := range p.Value[off : off+n] {
				switch {
				case c == ',':
					// Comma-list escape inside DNS quoted string needs \\,.
					b.WriteString(`\\,`)
				case c == '\\':
					// Backslash inside comma-list inside DNS quoted string needs \\\\.
					b.WriteString(`\\\\`)
				case c == '"':
					b.WriteString(`\"`)
				case c < 0x20 || c >= 0x7f:
					fmt.Fprintf(&b, "\\%03d", c)
				default:
					b.WriteByte(c)
				}
			}
			off += n
		}
		b.WriteByte('"')
		return b.String()
	case SVCBKeyNoDefaultALPN:
		return name
	case SVCBKeyPort:
		return fmt.Sprintf("port=%d", binary.BigEndian.Uint16(p.Value))
	case SVCBKeyIPv4Hint:
		parts := make([]string, 0, len(p.Value)/4)
		for i := 0; i+3 < len(p.Value); i += 4 {
			parts = append(parts, netip.AddrFrom4([4]byte(p.Value[i:i+4])).String())
		}
		return name + "=" + strings.Join(parts, ",")
	case SVCBKeyECH:
		return name + "=" + base64.StdEncoding.EncodeToString(p.Value)
	case SVCBKeyIPv6Hint:
		parts := make([]string, 0, len(p.Value)/16)
		for i := 0; i+15 < len(p.Value); i += 16 {
			parts = append(parts, netip.AddrFrom16([16]byte(p.Value[i:i+16])).String())
		}
		return name + "=" + strings.Join(parts, ",")
	default:
		if len(p.Value) == 0 {
			return name
		}
		return name + "=" + quoteSVCBString(p.Value)
	}
}

func formatPowerDNSSVCBParam(p SVCBParam) string {
	switch p.Key {
	case SVCBKeyALPN:
		var inner strings.Builder
		needsQuote := false
		first := true
		for off := 0; off < len(p.Value); {
			n := int(p.Value[off])
			off++
			if off+n > len(p.Value) {
				break
			}
			if !first {
				inner.WriteByte(',')
			}
			first = false
			for _, c := range p.Value[off : off+n] {
				if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == ',' || c == ';' || c == '(' || c == ')' {
					needsQuote = true
				}
				switch {
				case c == ',':
					inner.WriteString(`\\,`)
				case c == '\\':
					inner.WriteString(`\\\\`)
				case c == '"':
					inner.WriteString(`\"`)
				case c < 0x20 || c >= 0x7f:
					fmt.Fprintf(&inner, "\\%03d", c)
				default:
					inner.WriteByte(c)
				}
			}
			off += n
		}
		if needsQuote {
			return `alpn="` + inner.String() + `"`
		}
		return "alpn=" + inner.String()
	case SVCBKeyECH:
		return `ech="` + base64.StdEncoding.EncodeToString(p.Value) + `"`
	default:
		return formatSVCBParam(p)
	}
}

func quoteSVCBString(raw []byte) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range raw {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
