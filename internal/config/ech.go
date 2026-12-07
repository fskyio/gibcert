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

package config

import (
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"codeberg.org/emersion/go-scfg"
)

const (
	DefaultECHMaxNameLength = 64
	DefaultECHRotateEvery   = 24 * time.Hour
	DefaultECHDNSTTL        = 300
	minECHRotateDuration    = time.Minute
)

// ECH defines a managed TLS Encrypted Client Hello (ECH) key set, its
// rotation policy, optional DNS HTTPS/SVCB publication, and deploy targets.
type ECH struct {
	Name          string
	PublicName    string
	MaxNameLength int
	Key           ECHKeySpec
	Rotate        ECHRotateSpec
	DNS           []*ECHDNS
	Deploys       []*ECHDeploy
	Reloads       []string
}

// ECHKeySpec configures the HPKE KEM and cipher suites baked into ECHConfigs.
type ECHKeySpec struct {
	KEM          string
	CipherSuites []ECHCipherSuite
}

// ECHCipherSuite is one HPKE (KDF, AEAD) pair.
type ECHCipherSuite struct {
	KDF  string
	AEAD string
}

// ECHRotateSpec configures automatic ECH key rotation and retiring grace period.
type ECHRotateSpec struct {
	Every       time.Duration
	GracePeriod time.Duration
}

// ECHDNS defines one DNS HTTPS or SVCB publication target for an ECH block.
type ECHDNS struct {
	Name          string
	Provider      string
	Mode          string // "replace" or "patch"
	Type          string // "https" or "svcb"
	Scheme        string // required when Type == "svcb"
	Port          int    // 0 = default 443 for https; required for svcb
	TTL           int    // 0 = default (300 for replace; preserve existing for patch)
	Priority      int    // replace mode only; default 1
	Target        string // replace mode only; default "."
	ALPN          []string
	NoDefaultALPN bool
	IPv4Hints     []string
	IPv6Hints     []string
	Names         []string
}

// ECHDeploy defines one local or remote deploy target for ECH key/config files.
type ECHDeploy struct {
	Name      string
	Current   string
	Previous  string
	Config    string
	ConfigPEM string
	ConfigB64 string
	JSON      string
	Owner     string
	Group     string
	Mode      *fs.FileMode
	Before    string
	After     string
	Hosts     []string
}

// FindECH returns the ECH block named name, or nil if there is none.
func (c *Config) FindECH(name string) *ECH {
	for _, e := range c.ECHs {
		if e.Name == name {
			return e
		}
	}
	return nil
}

// UsesPreviousDeploy reports whether any deploy target writes the previous slot.
func (e *ECH) UsesPreviousDeploy() bool {
	for _, d := range e.Deploys {
		if d.Previous != "" {
			return true
		}
	}
	return false
}

// UsesPEMDeploy reports whether any deploy target writes an RFC 9934 PEM file.
func (e *ECH) UsesPEMDeploy() bool {
	for _, d := range e.Deploys {
		if d.Current != "" || d.Previous != "" {
			return true
		}
	}
	return false
}

// RecordType returns "HTTPS" or "SVCB".
func (d *ECHDNS) RecordType() string {
	if strings.EqualFold(d.Type, "svcb") {
		return "SVCB"
	}
	return "HTTPS"
}

// Owners returns the normalized DNS owner names (lowercase with trailing dot)
// under which records for d are published, deduplicated in configuration order.
func (d *ECHDNS) Owners() []string {
	seen := make(map[string]bool, len(d.Names))
	owners := make([]string, 0, len(d.Names))
	typ := strings.ToLower(d.Type)
	if typ == "" {
		typ = "https"
	}
	for _, raw := range d.Names {
		base := strings.ToLower(strings.TrimSuffix(raw, "."))
		var owner string
		switch {
		case typ == "svcb":
			owner = fmt.Sprintf("_%d._%s.%s.", d.Port, strings.ToLower(d.Scheme), base)
		case d.Port != 0 && d.Port != 443:
			owner = fmt.Sprintf("_%d._https.%s.", d.Port, base)
		default:
			owner = base + "."
		}
		if seen[owner] {
			continue
		}
		seen[owner] = true
		owners = append(owners, owner)
	}
	return owners
}

func parseECH(d *scfg.Directive) (*ECH, error) {
	name, err := singleParam(d)
	if err != nil {
		return nil, fmt.Errorf("ech: %w", err)
	}
	e := &ECH{Name: name}
	seenKey := false
	seenRotate := false
	for _, child := range d.Children {
		switch child.Name {
		case "public-name":
			if e.PublicName, err = singleParam(child); err != nil {
				return nil, fmt.Errorf("ech %q: %w", name, err)
			}
		case "max-name-length":
			s, perr := singleParam(child)
			if perr != nil {
				return nil, fmt.Errorf("ech %q: %w", name, perr)
			}
			n, perr := strconv.Atoi(s)
			if perr != nil {
				return nil, fmt.Errorf("ech %q: max-name-length %q: %w", name, s, perr)
			}
			e.MaxNameLength = n
		case "key":
			if seenKey {
				return nil, fmt.Errorf("ech %q: duplicate key block", name)
			}
			seenKey = true
			if err := parseECHKey(child, &e.Key); err != nil {
				return nil, fmt.Errorf("ech %q: %w", name, err)
			}
		case "rotate":
			if seenRotate {
				return nil, fmt.Errorf("ech %q: duplicate rotate block", name)
			}
			seenRotate = true
			if err := parseECHRotate(child, &e.Rotate); err != nil {
				return nil, fmt.Errorf("ech %q: %w", name, err)
			}
		case "dns":
			dnsTarget, perr := parseECHDNS(child)
			if perr != nil {
				return nil, fmt.Errorf("ech %q: %w", name, perr)
			}
			e.DNS = append(e.DNS, dnsTarget)
		case "deploy":
			dep, perr := parseECHDeploy(child)
			if perr != nil {
				return nil, fmt.Errorf("ech %q: %w", name, perr)
			}
			e.Deploys = append(e.Deploys, dep)
		case "reload":
			cmd, perr := singleParam(child)
			if perr != nil {
				return nil, fmt.Errorf("ech %q: %w", name, perr)
			}
			e.Reloads = append(e.Reloads, cmd)
		default:
			return nil, fmt.Errorf("ech %q: unknown directive %q", name, child.Name)
		}
	}
	return e, nil
}

func parseECHKey(d *scfg.Directive, k *ECHKeySpec) error {
	if len(d.Params) != 0 {
		return fmt.Errorf("key: takes no arguments")
	}
	for _, c := range d.Children {
		switch c.Name {
		case "kem":
			s, err := singleParam(c)
			if err != nil {
				return fmt.Errorf("key: %w", err)
			}
			k.KEM = s
		case "cipher-suite":
			if len(c.Params) != 2 {
				return fmt.Errorf("key: cipher-suite takes two arguments (<kdf> <aead>)")
			}
			k.CipherSuites = append(k.CipherSuites, ECHCipherSuite{
				KDF:  strings.ToLower(c.Params[0]),
				AEAD: strings.ToLower(c.Params[1]),
			})
		default:
			return fmt.Errorf("key: unknown directive %q", c.Name)
		}
	}
	return nil
}

func parseECHRotate(d *scfg.Directive, r *ECHRotateSpec) error {
	if len(d.Params) != 0 {
		return fmt.Errorf("rotate: takes no arguments")
	}
	for _, c := range d.Children {
		switch c.Name {
		case "every":
			s, err := singleParam(c)
			if err != nil {
				return fmt.Errorf("rotate: %w", err)
			}
			dur, err := parseExpiry(s)
			if err != nil {
				return fmt.Errorf("rotate: every %q: %w", s, err)
			}
			r.Every = dur
		case "grace-period":
			s, err := singleParam(c)
			if err != nil {
				return fmt.Errorf("rotate: %w", err)
			}
			dur, err := parseExpiry(s)
			if err != nil {
				return fmt.Errorf("rotate: grace-period %q: %w", s, err)
			}
			r.GracePeriod = dur
		default:
			return fmt.Errorf("rotate: unknown directive %q", c.Name)
		}
	}
	return nil
}

func parseECHDNS(d *scfg.Directive) (*ECHDNS, error) {
	name, err := singleParam(d)
	if err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}
	t := &ECHDNS{Name: name}
	for _, c := range d.Children {
		switch c.Name {
		case "provider":
			t.Provider, err = singleParam(c)
		case "mode":
			t.Mode, err = singleParam(c)
		case "type":
			t.Type, err = singleParam(c)
		case "scheme":
			t.Scheme, err = singleParam(c)
		case "port":
			var s string
			if s, err = singleParam(c); err != nil {
				break
			}
			n, perr := strconv.Atoi(s)
			if perr != nil {
				return nil, fmt.Errorf("dns %q: port %q: %w", name, s, perr)
			}
			t.Port = n
		case "ttl":
			var s string
			if s, err = singleParam(c); err != nil {
				break
			}
			n, perr := strconv.Atoi(s)
			if perr != nil || n <= 0 {
				return nil, fmt.Errorf("dns %q: ttl %q: must be a positive integer", name, s)
			}
			t.TTL = n
		case "priority":
			var s string
			if s, err = singleParam(c); err != nil {
				break
			}
			n, perr := strconv.Atoi(s)
			if perr != nil {
				return nil, fmt.Errorf("dns %q: priority %q: %w", name, s, perr)
			}
			t.Priority = n
		case "target":
			t.Target, err = singleParam(c)
		case "alpn":
			if len(c.Params) == 0 {
				return nil, fmt.Errorf("dns %q: alpn requires at least one protocol", name)
			}
			t.ALPN = append(t.ALPN, c.Params...)
		case "no-default-alpn":
			if len(c.Params) != 0 {
				return nil, fmt.Errorf("dns %q: no-default-alpn takes no arguments", name)
			}
			t.NoDefaultALPN = true
		case "ipv4hint":
			if len(c.Params) == 0 {
				return nil, fmt.Errorf("dns %q: ipv4hint requires at least one address", name)
			}
			t.IPv4Hints = append(t.IPv4Hints, c.Params...)
		case "ipv6hint":
			if len(c.Params) == 0 {
				return nil, fmt.Errorf("dns %q: ipv6hint requires at least one address", name)
			}
			t.IPv6Hints = append(t.IPv6Hints, c.Params...)
		case "names":
			if len(c.Params) == 0 {
				return nil, fmt.Errorf("dns %q: names requires at least one value", name)
			}
			t.Names = append(t.Names, c.Params...)
		default:
			return nil, fmt.Errorf("dns %q: unknown directive %q", name, c.Name)
		}
		if err != nil {
			return nil, fmt.Errorf("dns %q: %w", name, err)
		}
	}
	return t, nil
}

func parseECHDeploy(d *scfg.Directive) (*ECHDeploy, error) {
	name, err := singleParam(d)
	if err != nil {
		return nil, fmt.Errorf("deploy: %w", err)
	}
	dep := &ECHDeploy{Name: name}
	for _, c := range d.Children {
		switch c.Name {
		case "current":
			dep.Current, err = singleParam(c)
		case "previous":
			dep.Previous, err = singleParam(c)
		case "config":
			dep.Config, err = singleParam(c)
		case "config-pem":
			dep.ConfigPEM, err = singleParam(c)
		case "config-b64":
			dep.ConfigB64, err = singleParam(c)
		case "json":
			dep.JSON, err = singleParam(c)
		case "owner":
			dep.Owner, err = singleParam(c)
		case "group":
			dep.Group, err = singleParam(c)
		case "mode":
			s, perr := singleParam(c)
			if perr != nil {
				err = perr
				break
			}
			n, perr := strconv.ParseUint(s, 0, 32)
			if perr != nil {
				return nil, fmt.Errorf("deploy %q: mode %q: %w", name, s, perr)
			}
			if n > 0o777 {
				return nil, fmt.Errorf("deploy %q: mode %q: must be <= 0777", name, s)
			}
			m := fs.FileMode(n)
			dep.Mode = &m
		case "before":
			dep.Before, err = singleParam(c)
		case "after":
			dep.After, err = singleParam(c)
		case "host":
			if len(c.Params) == 0 {
				return nil, fmt.Errorf("deploy %q: host: want at least 1 argument", name)
			}
			dep.Hosts = append(dep.Hosts, c.Params...)
		default:
			return nil, fmt.Errorf("deploy %q: unknown directive %q", name, c.Name)
		}
		if err != nil {
			return nil, fmt.Errorf("deploy %q: %w", name, err)
		}
	}
	return dep, nil
}

var (
	supportedECHKEMs      = []string{"x25519", "p256", "p384", "mlkem768-x25519", "mlkem768-p256", "mlkem1024-p384", "mlkem768", "mlkem1024"}
	supportedECHKDFs      = []string{"hkdf-sha256", "hkdf-sha384", "hkdf-sha512"}
	supportedECHAEADs     = []string{"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"}
	echPatchEditorDrivers = []string{"exec", "pdns", "powerdns"}
)

func echKEMSupportsPEM(kem string) bool {
	switch kem {
	case "", "x25519", "p256", "p384":
		return true
	default:
		return false
	}
}

func validateECHPublicName(name string) error {
	if name == "" {
		return fmt.Errorf("public-name is required")
	}
	if IsIPName(name) {
		return fmt.Errorf("public-name %q: IP addresses are not valid ECH public names", name)
	}
	if strings.Contains(name, "*") {
		return fmt.Errorf("public-name %q: wildcards are not valid ECH public names", name)
	}
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" || len(trimmed) > 255 || strings.HasPrefix(trimmed, ".") {
		return fmt.Errorf("public-name %q: invalid DNS hostname", name)
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("public-name %q: invalid label %q", name, label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("public-name %q: invalid character %q", name, c)
			}
		}
	}
	return nil
}

func validateECHDNSName(name string) error {
	if name == "" {
		return fmt.Errorf("empty DNS name")
	}
	if IsIPName(name) {
		return fmt.Errorf("name %q: IP addresses are not valid HTTPS/SVCB owner names", name)
	}
	if strings.Contains(name, "*") {
		return fmt.Errorf("name %q: wildcard names are not valid HTTPS/SVCB owner names", name)
	}
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" || len(trimmed) > 255 || strings.HasPrefix(trimmed, ".") {
		return fmt.Errorf("name %q: invalid DNS name", name)
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("name %q: invalid label %q", name, label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c <= 0x20 || c >= 0x7f {
				return fmt.Errorf("name %q: invalid character %q", name, c)
			}
		}
	}
	return nil
}

func validateECH(e *ECH, providers map[string]*Provider, cfg *Config, dnsOwners map[string]string) []error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("ech %q: "+format, append([]any{e.Name}, args...)...))
	}
	if err := ValidateStateName(e.Name); err != nil {
		bad("invalid name: %v", err)
	}
	if err := validateECHPublicName(e.PublicName); err != nil {
		bad("%v", err)
	} else {
		e.PublicName = strings.ToLower(strings.TrimSuffix(e.PublicName, "."))
	}
	if e.MaxNameLength == 0 {
		e.MaxNameLength = DefaultECHMaxNameLength
	} else if e.MaxNameLength < 1 || e.MaxNameLength > 255 {
		bad("max-name-length %d must be in 1..255", e.MaxNameLength)
	}

	if e.Key.KEM == "" {
		e.Key.KEM = "x25519"
	} else {
		e.Key.KEM = strings.ToLower(e.Key.KEM)
		if !slices.Contains(supportedECHKEMs, e.Key.KEM) {
			bad("key: unsupported kem %q (supported: %s)", e.Key.KEM, strings.Join(supportedECHKEMs, ", "))
		}
	}
	if slices.Contains(supportedECHKEMs, e.Key.KEM) && !echKEMSupportsPEM(e.Key.KEM) && e.UsesPEMDeploy() {
		bad("key: kem %q cannot be deployed as RFC 9934 PEM (current/previous); use json/config* outputs or a DHKEM curve", e.Key.KEM)
	}
	seenSuite := map[string]bool{}
	for _, cs := range e.Key.CipherSuites {
		if !slices.Contains(supportedECHKDFs, cs.KDF) {
			bad("key: unsupported cipher-suite kdf %q (supported: %s)", cs.KDF, strings.Join(supportedECHKDFs, ", "))
		}
		if !slices.Contains(supportedECHAEADs, cs.AEAD) {
			bad("key: unsupported cipher-suite aead %q (supported: %s)", cs.AEAD, strings.Join(supportedECHAEADs, ", "))
		}
		key := cs.KDF + "/" + cs.AEAD
		if seenSuite[key] {
			bad("key: duplicate cipher-suite %s", key)
		}
		seenSuite[key] = true
	}

	if e.Rotate.Every == 0 {
		e.Rotate.Every = DefaultECHRotateEvery
	}
	if e.Rotate.Every < minECHRotateDuration {
		bad("rotate: every %s must be at least %s", e.Rotate.Every, minECHRotateDuration)
	}
	if e.Rotate.GracePeriod == 0 {
		e.Rotate.GracePeriod = e.Rotate.Every
	}
	if e.Rotate.GracePeriod < minECHRotateDuration {
		bad("rotate: grace-period %s must be at least %s", e.Rotate.GracePeriod, minECHRotateDuration)
	}

	seenDNS := map[string]bool{}
	for _, d := range e.DNS {
		if seenDNS[d.Name] {
			bad("duplicate dns %q", d.Name)
		}
		seenDNS[d.Name] = true
		errs = append(errs, validateECHDNS(e, d, providers, dnsOwners)...)
	}

	seenDeploy := map[string]bool{}
	for _, d := range e.Deploys {
		if seenDeploy[d.Name] {
			bad("duplicate deploy %q", d.Name)
		}
		seenDeploy[d.Name] = true
		if err := validateECHDeploy(d); err != nil {
			bad("deploy %q: %v", d.Name, err)
		}
		seenDeployHost := map[string]bool{}
		for _, h := range d.Hosts {
			if cfg.FindHost(h) == nil {
				bad("deploy %q: unknown host %q", d.Name, h)
			}
			if seenDeployHost[h] {
				bad("deploy %q: duplicate host %q", d.Name, h)
			}
			seenDeployHost[h] = true
		}
	}

	for _, cmd := range e.Reloads {
		if strings.TrimSpace(cmd) == "" {
			bad("reload command must not be empty")
		}
	}

	return errs
}

func validateECHDNS(e *ECH, d *ECHDNS, providers map[string]*Provider, dnsOwners map[string]string) []error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("ech %q: dns %q: "+format, append([]any{e.Name, d.Name}, args...)...))
	}
	if d.Provider == "" {
		bad("provider is required")
	} else if p, ok := providers[d.Provider]; !ok {
		bad("unknown provider %q", d.Provider)
	} else if p.Type != "dns" {
		bad("provider %q is not a dns provider", d.Provider)
	} else {
		mode := strings.ToLower(d.Mode)
		if mode == "" {
			mode = "replace"
		}
		if mode == "patch" {
			if !slices.Contains(echPatchEditorDrivers, p.Driver) {
				bad("mode patch requires a provider supporting RRset reads (%s), got driver %q", strings.Join(echPatchEditorDrivers, ", "), p.Driver)
			}
		} else if !slices.Contains(tlsaEditorDrivers, p.Driver) {
			bad("dns driver %q does not support persistent record edits (use one of: %s)", p.Driver, strings.Join(tlsaEditorDrivers, ", "))
		}
	}

	if d.Mode == "" {
		d.Mode = "replace"
	} else {
		d.Mode = strings.ToLower(d.Mode)
		if d.Mode != "replace" && d.Mode != "patch" {
			bad("mode %q: want \"replace\" or \"patch\"", d.Mode)
		}
	}

	if d.Type == "" {
		d.Type = "https"
	} else {
		d.Type = strings.ToLower(d.Type)
		if d.Type != "https" && d.Type != "svcb" {
			bad("type %q: want \"https\" or \"svcb\"", d.Type)
		}
	}

	if d.Type == "svcb" {
		if d.Scheme == "" {
			bad("type svcb requires scheme (for example: dns, smtp)")
		} else {
			d.Scheme = strings.ToLower(strings.TrimPrefix(d.Scheme, "_"))
			for i := 0; i < len(d.Scheme); i++ {
				c := d.Scheme[i]
				if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
					bad("invalid scheme %q", d.Scheme)
					break
				}
			}
		}
		if d.Port < 1 || d.Port > 65535 {
			bad("type svcb requires port in 1..65535")
		}
	} else {
		if d.Scheme != "" {
			bad("scheme is only valid for type svcb")
		}
		if d.Port < 0 || d.Port > 65535 {
			bad("port %d out of range (1..65535)", d.Port)
		}
	}

	if d.Mode == "patch" {
		if d.Priority != 0 {
			bad("priority is only valid in mode replace")
		}
		if d.Target != "" {
			bad("target is only valid in mode replace")
		}
		if len(d.ALPN) > 0 {
			bad("alpn is only valid in mode replace")
		}
		if d.NoDefaultALPN {
			bad("no-default-alpn is only valid in mode replace")
		}
		if len(d.IPv4Hints) > 0 {
			bad("ipv4hint is only valid in mode replace")
		}
		if len(d.IPv6Hints) > 0 {
			bad("ipv6hint is only valid in mode replace")
		}
	} else {
		if d.Priority == 0 {
			d.Priority = 1
		} else if d.Priority < 1 || d.Priority > 65535 {
			bad("priority %d must be in 1..65535", d.Priority)
		}
		if d.Target == "" {
			d.Target = "."
		} else if d.Target != "." {
			if err := validateECHDNSName(d.Target); err != nil {
				bad("target: %v", err)
			} else {
				d.Target = strings.ToLower(strings.TrimSuffix(d.Target, ".")) + "."
			}
		}
		for _, s := range d.IPv4Hints {
			addr, err := netip.ParseAddr(s)
			if err != nil || !addr.Is4() {
				bad("ipv4hint %q is not a valid IPv4 address", s)
			}
		}
		for _, s := range d.IPv6Hints {
			addr, err := netip.ParseAddr(s)
			if err != nil || !addr.Is6() || addr.Is4In6() {
				bad("ipv6hint %q is not a valid IPv6 address", s)
			}
		}
		if d.TTL == 0 {
			d.TTL = DefaultECHDNSTTL
		}
	}

	if d.TTL < 0 {
		bad("ttl must be positive")
	} else if d.TTL > 0 && e.Rotate.GracePeriod > 0 && time.Duration(d.TTL)*time.Second >= e.Rotate.GracePeriod {
		bad("ttl (%ds) must be less than rotate.grace-period (%s)", d.TTL, e.Rotate.GracePeriod)
	}

	if len(d.Names) == 0 {
		bad("names is required")
	} else {
		validNames := true
		for _, name := range d.Names {
			if err := validateECHDNSName(name); err != nil {
				bad("%v", err)
				validNames = false
			}
		}
		if validNames {
			recType := d.RecordType()
			for _, owner := range d.Owners() {
				key := owner + "|" + recType
				label := fmt.Sprintf("ech %q dns %q", e.Name, d.Name)
				if prev, dup := dnsOwners[key]; dup {
					bad("%s owner %q collides with %s", recType, owner, prev)
				} else {
					dnsOwners[key] = label
				}
			}
		}
	}
	return errs
}

func validateECHDeploy(d *ECHDeploy) error {
	if d.Current == "" && d.Previous == "" && d.Config == "" && d.ConfigPEM == "" && d.ConfigB64 == "" && d.JSON == "" {
		return fmt.Errorf("at least one of current, previous, config, config-pem, config-b64, json must be set")
	}
	for _, p := range []struct{ name, val string }{
		{"current", d.Current}, {"previous", d.Previous},
		{"config", d.Config}, {"config-pem", d.ConfigPEM},
		{"config-b64", d.ConfigB64}, {"json", d.JSON},
	} {
		if p.val != "" && !strings.HasPrefix(p.val, "/") {
			return fmt.Errorf("%s: must be an absolute path, got %q", p.name, p.val)
		}
	}
	if (d.Current != "" || d.Previous != "" || d.JSON != "") && d.Mode != nil && *d.Mode&0o117 != 0 {
		return fmt.Errorf("private-key mode must not permit other access or execution, got %#o", *d.Mode)
	}
	if d.Before != "" && d.After == "" {
		return fmt.Errorf("before hook requires an after hook for recovery")
	}
	return nil
}
