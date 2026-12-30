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
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/onion"
)

var supportedDNSDrivers = []string{"exec", "manual", "nsupdate", "pdns", "powerdns", "rfc2136"}

const (
	DefaultLocalCAValidFor   = 10 * 365 * 24 * time.Hour
	DefaultLocalCertValidFor = 90 * 24 * time.Hour
)

func (c *Config) Validate() error {
	var errs []error

	cas := caProfiles(c.CAs)
	seenCA := map[string]bool{}
	for _, ca := range c.CAs {
		if err := ValidateStateName(ca.Name); err != nil {
			errs = append(errs, fmt.Errorf("ca %q: invalid name: %w", ca.Name, err))
		}
		if _, dup := seenCA[ca.Name]; dup {
			errs = append(errs, fmt.Errorf("duplicate ca %q", ca.Name))
			continue
		}
		seenCA[ca.Name] = true
		if ca.Type == "" {
			ca.Type = "acme"
		}
		switch ca.Type {
		case "acme":
			if ca.Directory == "" {
				errs = append(errs, fmt.Errorf("ca %q: directory is required", ca.Name))
			}
			if ca.Proxy != "" {
				if err := validateProxyURL(ca.Proxy); err != nil {
					errs = append(errs, fmt.Errorf("ca %q: proxy: %w", ca.Name, err))
				}
			}
			if ca.CommonName != "" {
				errs = append(errs, fmt.Errorf("ca %q: common-name is only valid for local ca", ca.Name))
			}
			if ca.ValidFor != 0 {
				errs = append(errs, fmt.Errorf("ca %q: valid-for is only valid for local ca; for ACME certificate lifetimes, use profile if the CA advertises one", ca.Name))
			}
			if err := validateEmptyKey(&ca.Key); err != nil {
				errs = append(errs, fmt.Errorf("ca %q: key is only valid for local ca", ca.Name))
			}
		case "local":
			if ca.Directory != "" {
				errs = append(errs, fmt.Errorf("ca %q: directory is only valid for acme ca", ca.Name))
			}
			if ca.Proxy != "" {
				errs = append(errs, fmt.Errorf("ca %q: proxy is only valid for acme ca", ca.Name))
			}
			if ca.ValidFor < 0 {
				errs = append(errs, fmt.Errorf("ca %q: valid-for must be >= 0", ca.Name))
			}
			if err := validateKey(&ca.Key); err != nil {
				errs = append(errs, fmt.Errorf("ca %q: %w", ca.Name, err))
			}
		default:
			errs = append(errs, fmt.Errorf("ca %q: unsupported type %q", ca.Name, ca.Type))
		}
	}

	accounts := map[string]*Account{}
	for _, a := range c.Accounts {
		if err := ValidateStateName(a.Name); err != nil {
			errs = append(errs, fmt.Errorf("account %q: invalid name: %w", a.Name, err))
		}
		if _, dup := accounts[a.Name]; dup {
			errs = append(errs, fmt.Errorf("duplicate account %q", a.Name))
			continue
		}
		accounts[a.Name] = a
		explicitProxy := a.Proxy != ""
		if explicitProxy {
			if err := validateProxyURL(a.Proxy); err != nil {
				errs = append(errs, fmt.Errorf("account %q: proxy: %w", a.Name, err))
			}
		}
		if a.CA != "" {
			ca, ok := cas[a.CA]
			if !ok {
				errs = append(errs, fmt.Errorf("account %q: unknown ca %q", a.Name, a.CA))
			} else if ca.Type != "acme" {
				errs = append(errs, fmt.Errorf("account %q: ca %q is %s, want acme", a.Name, a.CA, ca.Type))
			} else {
				a.Directory = ca.Directory
				if !explicitProxy {
					a.Proxy = ca.Proxy
				}
				if a.Directory == "" {
					errs = append(errs, fmt.Errorf("account %q: directory is required", a.Name))
				}
			}
		} else {
			ca, ok := cas[a.Name]
			if !ok {
				errs = append(errs, fmt.Errorf("account %q: ca is required", a.Name))
			} else if ca.Type != "acme" {
				errs = append(errs, fmt.Errorf("account %q: ca %q is %s, want acme", a.Name, ca.Name, ca.Type))
			} else {
				a.CA = ca.Name
				a.Directory = ca.Directory
				if !explicitProxy {
					a.Proxy = ca.Proxy
				}
				if a.Directory == "" {
					errs = append(errs, fmt.Errorf("account %q: directory is required", a.Name))
				}
			}
		}
		if a.EAB != nil {
			if a.EAB.KID == "" {
				errs = append(errs, fmt.Errorf("account %q: eab: kid is required", a.Name))
			}
			if err := validateSecretValue(&a.EAB.HMACKey); err != nil {
				errs = append(errs, fmt.Errorf("account %q: eab: hmac-key: %w", a.Name, err))
			}
		}
	}

	providers := map[string]*Provider{}
	for _, p := range c.Providers {
		if _, dup := providers[p.Name]; dup {
			errs = append(errs, fmt.Errorf("duplicate provider %q", p.Name))
			continue
		}
		providers[p.Name] = p
		if p.Type == "" {
			errs = append(errs, fmt.Errorf("provider %q: type is required", p.Name))
		} else if p.Type != "dns" {
			errs = append(errs, fmt.Errorf("provider %q: unknown type %q", p.Name, p.Type))
		}
		if p.Driver == "" {
			errs = append(errs, fmt.Errorf("provider %q: driver is required", p.Name))
		} else if p.Type == "dns" && !slices.Contains(supportedDNSDrivers, p.Driver) {
			errs = append(errs, fmt.Errorf("provider %q: unsupported dns driver %q (supported: %s)", p.Name, p.Driver, strings.Join(supportedDNSDrivers, ", ")))
		}
		if p.Type == "dns" && p.Driver == "exec" {
			errs = append(errs, validateGibDNSProvider(p)...)
		}
		seenSecret := map[string]bool{}
		for _, s := range p.Secrets {
			if seenSecret[s.Name] {
				errs = append(errs, fmt.Errorf("provider %q: duplicate secret %q", p.Name, s.Name))
			}
			seenSecret[s.Name] = true
			if err := validateSecretValue(&SecretValue{
				File:              s.File,
				Value:             s.Value,
				Env:               s.Env,
				Command:           s.Command,
				SystemdCredential: s.SystemdCredential,
			}); err != nil {
				errs = append(errs, fmt.Errorf("provider %q: secret %q: %w", p.Name, s.Name, err))
			}
		}
	}

	if c.GlobalChallenge != nil {
		gc := c.GlobalChallenge
		if gc.Type != "http-01" {
			errs = append(errs, fmt.Errorf("global challenge: only http-01 supported at top level, got %q", gc.Type))
		} else if (gc.Webroot == "") == (gc.Listen == "") {
			errs = append(errs, fmt.Errorf("global challenge http-01: exactly one of webroot or listen is required"))
		} else if gc.Listen != "" {
			if _, _, err := net.SplitHostPort(gc.Listen); err != nil {
				errs = append(errs, fmt.Errorf("global challenge http-01: listen %q: %w", gc.Listen, err))
			}
		}
	}

	// Resolve group references into each certificate before validating the
	// certificates themselves, so validation sees fully merged fields.
	errs = append(errs, c.applyGroups()...)

	seenHost := map[string]bool{}
	for _, h := range c.Hosts {
		errs = append(errs, validateHost(h, seenHost)...)
	}

	seenCert := map[string]bool{}
	type destinationKey struct{ host, path string }
	type destination struct{ owner, deploy, kind string }
	destinations := map[destinationKey]destination{}
	for _, cert := range c.Certificates {
		if err := ValidateStateName(cert.Name); err != nil {
			errs = append(errs, fmt.Errorf("certificate %q: invalid name: %w", cert.Name, err))
		}
		if seenCert[cert.Name] {
			errs = append(errs, fmt.Errorf("duplicate certificate %q", cert.Name))
			continue
		}
		seenCert[cert.Name] = true

		certUsesACME := false
		if cert.Account != "" && cert.CA != "" {
			errs = append(errs, fmt.Errorf("certificate %q: exactly one of account or ca is required", cert.Name))
		} else if cert.Account == "" && cert.CA == "" {
			errs = append(errs, fmt.Errorf("certificate %q: account or ca is required", cert.Name))
		} else if cert.Account != "" {
			if _, ok := accounts[cert.Account]; !ok {
				errs = append(errs, fmt.Errorf("certificate %q: unknown account %q", cert.Name, cert.Account))
			} else {
				certUsesACME = true
			}
		} else {
			ca, ok := cas[cert.CA]
			if !ok {
				errs = append(errs, fmt.Errorf("certificate %q: unknown ca %q", cert.Name, cert.CA))
			} else {
				switch ca.Type {
				case "acme":
					certUsesACME = true
					if cert.ValidFor != 0 {
						errs = append(errs, fmt.Errorf("certificate %q: valid-for is only valid for local ca certificates; for ACME short-lived certificates, use profile if the CA advertises one", cert.Name))
					}
				case "local":
					if cert.ValidFor < 0 {
						errs = append(errs, fmt.Errorf("certificate %q: valid-for must be >= 0", cert.Name))
					}
					if cert.PreferredChain != "" {
						errs = append(errs, fmt.Errorf("certificate %q: preferred-chain is only valid for acme certificates", cert.Name))
					}
					if cert.Challenge.Type != "" || len(cert.Challenge.Providers) != 0 || cert.Challenge.Webroot != "" || cert.Challenge.PropagationTimeout != nil {
						errs = append(errs, fmt.Errorf("certificate %q: challenge is only valid for acme certificates", cert.Name))
					}
					if cert.Onion != nil {
						errs = append(errs, fmt.Errorf("certificate %q: onion is only valid for acme certificates", cert.Name))
					}
				default:
					errs = append(errs, fmt.Errorf("certificate %q: ca %q has unsupported type %q", cert.Name, cert.CA, ca.Type))
				}
			}
		}

		if len(cert.Names) == 0 {
			errs = append(errs, fmt.Errorf("certificate %q: names is required", cert.Name))
		}

		if err := validateKey(&cert.Key); err != nil {
			errs = append(errs, fmt.Errorf("certificate %q: %w", cert.Name, err))
		}

		if certUsesACME {
			hasOnion := false
			for _, name := range cert.Names {
				if onion.IsOnionName(name) {
					hasOnion = true
					if _, err := onion.ParseName(name); err != nil {
						errs = append(errs, fmt.Errorf("certificate %q: names: %w", cert.Name, err))
					}
				}
			}
			if cert.Onion != nil {
				errs = append(errs, validateOnion(cert, hasOnion)...)
			}
			if err := validateChallenge(cert, providers, c.GlobalChallenge); err != nil {
				errs = append(errs, fmt.Errorf("certificate %q: %w", cert.Name, err))
			}
		}

		seenDeploy := map[string]bool{}
		for _, d := range cert.Deploys {
			if seenDeploy[d.Name] {
				errs = append(errs, fmt.Errorf("certificate %q: duplicate deploy %q", cert.Name, d.Name))
			}
			seenDeploy[d.Name] = true
			if err := validateDeploy(d); err != nil {
				errs = append(errs, fmt.Errorf("certificate %q: deploy %q: %w", cert.Name, d.Name, err))
			}
			if _, local, _ := LocalCAForCertificate(c, cert); local && d.CredentialList != "" {
				errs = append(errs, fmt.Errorf("certificate %q: deploy %q: credential-list requires an ACME CA", cert.Name, d.Name))
			}
			seenDeployHost := map[string]bool{}
			for _, h := range d.Hosts {
				if c.FindHost(h) == nil {
					errs = append(errs, fmt.Errorf("certificate %q: deploy %q: unknown host %q", cert.Name, d.Name, h))
				}
				if seenDeployHost[h] {
					errs = append(errs, fmt.Errorf("certificate %q: deploy %q: duplicate host %q", cert.Name, d.Name, h))
				}
				seenDeployHost[h] = true
			}
			// An empty host name is this machine.
			targets := slices.Compact(slices.Sorted(slices.Values(d.Hosts)))
			if len(targets) == 0 {
				targets = []string{""}
			}
			for _, output := range []struct{ kind, path string }{
				{"cert", d.Cert}, {"chain", d.Chain}, {"fullchain", d.Fullchain}, {"credential-list", d.CredentialList},
				{"key", d.Key}, {"cert-der", d.CertDER}, {"key-der", d.KeyDER},
			} {
				if output.path == "" {
					continue
				}
				path := filepath.Clean(output.path)
				for _, host := range targets {
					key := destinationKey{host, path}
					if previous, ok := destinations[key]; ok {
						if host == "" {
							errs = append(errs, fmt.Errorf("certificate %q: deploy %q: %s destination %q collides with %s deploy %q %s", cert.Name, d.Name, output.kind, path, previous.owner, previous.deploy, previous.kind))
						} else {
							errs = append(errs, fmt.Errorf("certificate %q: deploy %q: %s destination %q on host %q collides with %s deploy %q %s", cert.Name, d.Name, output.kind, path, host, previous.owner, previous.deploy, previous.kind))
						}
					} else {
						destinations[key] = destination{fmt.Sprintf("certificate %q", cert.Name), d.Name, output.kind}
					}
				}
			}
		}

		for _, cmd := range cert.Reloads {
			if strings.TrimSpace(cmd) == "" {
				errs = append(errs, fmt.Errorf("certificate %q: reload command must not be empty", cert.Name))
			}
		}

		if cert.TLSA != nil {
			if err := validateTLSA(cert, providers); err != nil {
				errs = append(errs, fmt.Errorf("certificate %q: %w", cert.Name, err))
			}
		}

		if len(cert.Failover) > 0 {
			errs = append(errs, validateFailover(cert, certUsesACME, accounts, cas)...)
		}
	}

	errs = append(errs, validateDependencies(c.Certificates)...)

	seenECH := map[string]bool{}
	echDNSOwners := map[string]string{}
	for _, e := range c.ECHs {
		if seenECH[e.Name] {
			errs = append(errs, fmt.Errorf("duplicate ech %q", e.Name))
			continue
		}
		seenECH[e.Name] = true
		errs = append(errs, validateECH(e, providers, c, echDNSOwners)...)
		for _, d := range e.Deploys {
			targets := slices.Compact(slices.Sorted(slices.Values(d.Hosts)))
			if len(targets) == 0 {
				targets = []string{""}
			}
			for _, output := range []struct{ kind, path string }{
				{"current", d.Current}, {"previous", d.Previous},
				{"config", d.Config}, {"config-pem", d.ConfigPEM},
				{"config-b64", d.ConfigB64}, {"json", d.JSON},
			} {
				if output.path == "" {
					continue
				}
				path := filepath.Clean(output.path)
				for _, host := range targets {
					key := destinationKey{host, path}
					if previous, ok := destinations[key]; ok {
						if host == "" {
							errs = append(errs, fmt.Errorf("ech %q: deploy %q: %s destination %q collides with %s deploy %q %s", e.Name, d.Name, output.kind, path, previous.owner, previous.deploy, previous.kind))
						} else {
							errs = append(errs, fmt.Errorf("ech %q: deploy %q: %s destination %q on host %q collides with %s deploy %q %s", e.Name, d.Name, output.kind, path, host, previous.owner, previous.deploy, previous.kind))
						}
					} else {
						destinations[key] = destination{fmt.Sprintf("ech %q", e.Name), d.Name, output.kind}
					}
				}
			}
		}
	}

	return errors.Join(errs...)
}

// validateHost checks one host block and applies defaults. seen tracks the
// host names already validated.
func validateHost(h *Host, seen map[string]bool) []error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("host %q: "+format, append([]any{h.Name}, args...)...))
	}
	if err := ValidateStateName(h.Name); err != nil {
		bad("invalid name: %v", err)
	} else if strings.ContainsAny(h.Name, "@ \t\r\n") {
		bad("invalid name: must not contain '@' or whitespace")
	}
	if seen[h.Name] {
		errs = append(errs, fmt.Errorf("duplicate host %q", h.Name))
		return errs
	}
	seen[h.Name] = true

	switch {
	case h.Address == "":
		bad("address is required")
	case strings.HasPrefix(h.Address, "-"):
		bad("address %q must not start with '-'", h.Address)
	case strings.ContainsAny(h.Address, " \t\r\n"):
		bad("address %q must not contain whitespace", h.Address)
	}
	if h.User != "" {
		switch {
		case strings.HasPrefix(h.User, "-"):
			bad("user %q must not start with '-'", h.User)
		case strings.ContainsAny(h.User, "@: \t\r\n"):
			bad("user %q must not contain whitespace, '@' or ':'", h.User)
		}
	}
	if h.Port < 0 || h.Port > 65535 {
		bad("port %d out of range (1-65535)", h.Port)
	}
	if h.IdentityFile != "" && !strings.HasPrefix(h.IdentityFile, "/") {
		bad("identity-file %q must be an absolute path", h.IdentityFile)
	}
	if h.KnownHosts != "" && !strings.HasPrefix(h.KnownHosts, "/") {
		bad("known-hosts %q must be an absolute path", h.KnownHosts)
	}
	switch {
	case h.Timeout < 0:
		bad("timeout must be >= 0")
	case h.Timeout == 0:
		h.Timeout = DefaultHostTimeout
	}
	if h.RemoteCommand == "" {
		h.RemoteCommand = DefaultHostRemoteCommand
	}
	if strings.HasPrefix(h.RemoteCommand, "-") {
		bad("remote-command %q must not start with '-'", h.RemoteCommand)
	}
	for _, r := range h.RemoteCommand {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./+-", r)) {
			bad("remote-command %q contains unsupported character %q (allowed: A-Z a-z 0-9 _ . / + -)", h.RemoteCommand, r)
			break
		}
	}
	return errs
}

func ValidateStateName(name string) error {
	switch {
	case name == "":
		return errors.New("must not be empty")
	case name == "." || name == "..":
		return errors.New("must be a single path component")
	case strings.ContainsAny(name, `/\`):
		return errors.New("must not contain path separators")
	case strings.ContainsRune(name, '\x00'):
		return errors.New("must not contain NUL")
	default:
		return nil
	}
}

// issuerKey identifies an issuer by its account or ca reference, for detecting
// duplicate entries across a certificate's primary issuer and its failover
// list. Two entries naming the same account (explicit or implicit) collide.
func issuerKey(account, ca string) string {
	if account != "" {
		return "account:" + account
	}
	return "ca:" + ca
}

func validateFailover(cert *Certificate, certUsesACME bool, accounts map[string]*Account, cas map[string]*CA) []error {
	var errs []error
	if !certUsesACME {
		errs = append(errs, fmt.Errorf("certificate %q: failover is only valid for acme certificates", cert.Name))
	}
	seen := map[string]bool{issuerKey(cert.Account, cert.CA): true}
	for _, iss := range cert.Failover {
		if iss.Account != "" {
			if _, ok := accounts[iss.Account]; !ok {
				errs = append(errs, fmt.Errorf("certificate %q: failover: unknown account %q", cert.Name, iss.Account))
			}
		} else {
			ca, ok := cas[iss.CA]
			if !ok {
				errs = append(errs, fmt.Errorf("certificate %q: failover: unknown ca %q", cert.Name, iss.CA))
			} else if ca.Type != "acme" {
				errs = append(errs, fmt.Errorf("certificate %q: failover: ca %q is %s, want acme", cert.Name, iss.CA, ca.Type))
			}
		}
		key := issuerKey(iss.Account, iss.CA)
		if seen[key] {
			errs = append(errs, fmt.Errorf("certificate %q: failover: duplicate issuer %s", cert.Name, key))
		}
		seen[key] = true
	}
	return errs
}

func validateSecretValue(s *SecretValue) error {
	count := 0
	if s.File != "" {
		count++
	}
	if s.Value != "" {
		count++
	}
	if s.Env != "" {
		count++
	}
	if len(s.Command) > 0 {
		count++
	}
	if s.SystemdCredential != "" {
		count++
	}
	if count != 1 {
		return fmt.Errorf("exactly one of file, value, env, command, or systemd-credential is required")
	}
	return nil
}

var tlsaEditorDrivers = []string{"exec", "nsupdate", "rfc2136", "pdns", "powerdns"}

func validateTLSA(cert *Certificate, providers map[string]*Provider) error {
	t := cert.TLSA
	if len(t.Providers) == 0 {
		return fmt.Errorf("tlsa: provider is required")
	}
	if err := validateProviderRoutes(t.Providers, providers); err != nil {
		return fmt.Errorf("tlsa: %w", err)
	}
	for _, route := range t.Providers {
		if driver := providers[route.Provider].Driver; !slices.Contains(tlsaEditorDrivers, driver) {
			return fmt.Errorf("tlsa: dns driver %q does not support persistent record edits (use one of: %s)", driver, strings.Join(tlsaEditorDrivers, ", "))
		}
	}
	if len(t.Ports) == 0 {
		return fmt.Errorf("tlsa: at least one port is required")
	}
	for _, name := range t.Names {
		switch {
		case IsIPName(name):
			return fmt.Errorf("tlsa: name %q: IP addresses are not valid TLSA owner names", name)
		case IsOnionName(name):
			return fmt.Errorf("tlsa: name %q: .onion domains are not valid TLSA owner names", name)
		case strings.Contains(name, "*"):
			return fmt.Errorf("tlsa: name %q: wildcard names are not valid TLSA owner names", name)
		}
	}
	if len(t.Names) == 0 && len(cert.Names) != 0 && !slices.ContainsFunc(cert.Names, func(name string) bool { return !IsIPName(name) && !IsOnionName(name) }) {
		return fmt.Errorf("tlsa: certificate has no DNS names that can own TLSA records; set tlsa names or remove the tlsa block")
	}
	for _, owner := range cert.TLSAOwners() {
		if t.Providers.For(owner) == "" {
			return fmt.Errorf("tlsa: no provider covers %s; list its domain on a provider line or add a provider without domains", owner)
		}
	}
	if t.Usage == 0 && t.Selector == 0 && t.MatchingType == 0 {
		t.Usage = 3
		t.Selector = 1
		t.MatchingType = 1
	}
	if t.Usage != 3 {
		return fmt.Errorf("tlsa: only DANE-EE (usage 3) is supported, got %d", t.Usage)
	}
	if t.Selector != 1 {
		return fmt.Errorf("tlsa: only SPKI (selector 1) is supported, got %d", t.Selector)
	}
	if t.MatchingType != 1 && t.MatchingType != 2 {
		return fmt.Errorf("tlsa: matching type must be 1 (SHA-256) or 2 (SHA-512), got %d", t.MatchingType)
	}
	if t.TTL == 0 {
		t.TTL = 3600
	}
	if t.TTL < 0 {
		return fmt.Errorf("tlsa: ttl must be positive")
	}
	renewWindow := cert.Renew.BeforeExpiry
	if renewWindow == 0 {
		renewWindow = 30 * 24 * time.Hour
	}
	if time.Duration(t.TTL)*time.Second >= renewWindow {
		return fmt.Errorf("tlsa: ttl (%ds) must be less than the renewal window (%s)", t.TTL, renewWindow)
	}
	return nil
}

// validateProviderRoutes checks the routes themselves. Whether they cover every
// name is up to the caller; a route that covers none is allowed, so that a
// group can share one table between certificates.
func validateProviderRoutes(routes ProviderRoutes, providers map[string]*Provider) error {
	hasDefault := false
	seen := map[string]bool{}
	for _, route := range routes {
		p, ok := providers[route.Provider]
		if !ok {
			return fmt.Errorf("unknown provider %q", route.Provider)
		}
		if p.Type != "dns" {
			return fmt.Errorf("provider %q is not a dns provider", route.Provider)
		}
		if len(route.Domains) == 0 {
			if hasDefault {
				return fmt.Errorf("provider %q: only one provider may be listed without domains", route.Provider)
			}
			hasDefault = true
		}
		for _, domain := range route.Domains {
			key := strings.ToLower(strings.TrimSuffix(domain, "."))
			if IsIPName(key) || IsOnionName(key) || strings.Contains(key, "*") || slices.Contains(strings.Split(key, "."), "") {
				return fmt.Errorf("provider %q: %q is not a valid domain (subdomains are always included; wildcards, IP addresses, and .onion names are not accepted)", route.Provider, domain)
			}
			if seen[key] {
				return fmt.Errorf("provider %q: domain %q is listed more than once", route.Provider, domain)
			}
			seen[key] = true
		}
	}
	return nil
}

func validateGibDNSProvider(p *Provider) []error {
	var errs []error
	command := p.Fields["command"]
	if len(command) == 0 || command[0] == "" {
		errs = append(errs, fmt.Errorf("provider %q: gibdns exec driver requires command", p.Name))
	}
	for _, name := range []string{"present", "cleanup", "add-record", "remove-record"} {
		if _, ok := p.Fields[name]; ok {
			errs = append(errs, fmt.Errorf("provider %q: legacy exec field %q is not supported; gibdns uses command for every method", p.Name, name))
		}
	}
	if p.HandlesPropagation {
		errs = append(errs, fmt.Errorf("provider %q: propagation provider is not supported by gibdns; gibcert performs propagation checks", p.Name))
	}
	if zone, ok := p.Fields["zone"]; ok {
		if len(zone) != 1 || zone[0] == "" {
			errs = append(errs, fmt.Errorf("provider %q: gibdns zone requires exactly one non-empty value", p.Name))
		}
	}
	for name, values := range p.Fields {
		if name == "command" || name == "zone" {
			continue
		}
		if len(values) == 0 {
			errs = append(errs, fmt.Errorf("provider %q: gibdns config field %q requires at least one value", p.Name, name))
		}
	}
	return errs
}

func validateKey(k *KeySpec) error {
	switch k.Type {
	case "", "ecdsa":
		curve := k.Curve
		if curve == "" {
			curve = "p384"
		}
		if curve != "p256" && curve != "p384" {
			return fmt.Errorf("key: unsupported ecdsa curve %q", k.Curve)
		}
		if k.Bits != 0 {
			return fmt.Errorf("key: bits is only valid for rsa")
		}
	case "rsa":
		if k.Curve != "" {
			return fmt.Errorf("key: curve is only valid for ecdsa")
		}
		if k.Bits != 0 && k.Bits != 2048 && k.Bits != 3072 && k.Bits != 4096 {
			return fmt.Errorf("key: unsupported rsa bits %d", k.Bits)
		}
	case "mldsa44", "mldsa65", "mldsa87":
		if k.Curve != "" {
			return fmt.Errorf("key: curve is only valid for ecdsa")
		}
		if k.Bits != 0 {
			return fmt.Errorf("key: bits is only valid for rsa")
		}
	default:
		return fmt.Errorf("key: unsupported type %q", k.Type)
	}
	return nil
}

func validateEmptyKey(k *KeySpec) error {
	if k.Type != "" || k.Curve != "" || k.Bits != 0 || k.Reuse {
		return fmt.Errorf("key block is not allowed")
	}
	return nil
}

// IsIPName reports whether name is an IP address literal rather than a DNS
// name. IP identifiers are issued under RFC 8738.
func IsIPName(name string) bool {
	return net.ParseIP(name) != nil
}

func validateChallenge(cert *Certificate, providers map[string]*Provider, gc *GlobalChallenge) error {
	ch := cert.Challenge
	// IP identifiers (RFC 8738) are only validatable with http-01 or
	// tls-alpn-01, never the DNS-based challenges.
	hasIP := false
	hasOnion := false
	hasNonOnion := false
	hasWildcardOnion := false
	for _, name := range cert.Names {
		if IsIPName(name) {
			hasIP = true
		}
		if IsOnionName(name) {
			hasOnion = true
			if strings.HasPrefix(strings.ToLower(name), "*.") {
				hasWildcardOnion = true
			}
		} else {
			hasNonOnion = true
		}
	}
	effective := ch.Type
	if effective == "" && gc != nil {
		effective = gc.Type
	}
	if hasIP {
		switch effective {
		case "http-01", "tls-alpn-01":
			// supported for IP identifiers (RFC 8738 section 4)
		default:
			return fmt.Errorf("challenge %s: IP identifiers require http-01 or tls-alpn-01", effective)
		}
	}
	if hasOnion {
		switch effective {
		case "http-01", "tls-alpn-01", "onion-csr-01":
			// supported for .onion identifiers (RFC 9799 section 3)
		case "":
			// handled by missing-challenge error below
		default:
			return fmt.Errorf("challenge %s: .onion identifiers cannot use DNS challenges (use http-01, tls-alpn-01, or onion-csr-01)", effective)
		}
		if hasWildcardOnion && effective != "" && effective != "onion-csr-01" {
			return fmt.Errorf("challenge %s: wildcard .onion identifiers require onion-csr-01", effective)
		}
	}
	if ch.Type == "" {
		if gc != nil && gc.Type == "http-01" {
			return nil
		}
		return fmt.Errorf("challenge is required (no global default configured)")
	}
	if ch.Type != "dns-01" && ch.Type != "dns-persist-01" {
		if ch.AliasFQDN != "" || ch.AliasDomain != "" {
			return fmt.Errorf("challenge %s: alias-fqdn and alias-domain are only valid for dns-01 and dns-persist-01", ch.Type)
		}
	}
	if ch.AliasFQDN != "" && ch.AliasDomain != "" {
		return fmt.Errorf("challenge %s: alias-fqdn and alias-domain are mutually exclusive", ch.Type)
	}
	if ch.Type != "http-01" && ch.Type != "tls-alpn-01" && ch.Listen != "" {
		return fmt.Errorf("challenge %s: listen is only valid for http-01 and tls-alpn-01", ch.Type)
	}
	if ch.Type != "http-01" && ch.Webroot != "" {
		return fmt.Errorf("challenge %s: webroot is only valid for http-01", ch.Type)
	}
	switch ch.Type {
	case "http-01":
		webroot := ch.Webroot
		listen := ch.Listen
		if webroot == "" && listen == "" && gc != nil && gc.Type == "http-01" {
			webroot = gc.Webroot
			listen = gc.Listen
		}
		if webroot == "" && listen == "" {
			return fmt.Errorf("challenge http-01: one of webroot or listen is required (no global default)")
		}
		if webroot != "" && listen != "" {
			return fmt.Errorf("challenge http-01: webroot and listen are mutually exclusive")
		}
		if listen != "" {
			if _, _, err := net.SplitHostPort(listen); err != nil {
				return fmt.Errorf("challenge http-01: listen %q: %w", listen, err)
			}
		}
	case "tls-alpn-01":
		if ch.Listen == "" {
			return fmt.Errorf("challenge tls-alpn-01: listen is required")
		}
		if _, _, err := net.SplitHostPort(ch.Listen); err != nil {
			return fmt.Errorf("challenge tls-alpn-01: listen %q: %w", ch.Listen, err)
		}
		if len(ch.Providers) != 0 {
			return fmt.Errorf("challenge tls-alpn-01: provider is only valid for dns challenges")
		}
	case "dns-01", "dns-persist-01":
		if ch.Type == "dns-01" && len(ch.Providers) == 0 {
			return fmt.Errorf("challenge dns-01: provider is required")
		}
		if err := validateProviderRoutes(ch.Providers, providers); err != nil {
			return fmt.Errorf("challenge %s: %w", ch.Type, err)
		}
		// An alias puts every record in one zone, so several providers cannot
		// all be right.
		if ch.AliasFQDN != "" || ch.AliasDomain != "" {
			if slices.ContainsFunc(ch.Providers, func(r ProviderRoute) bool { return r.Provider != ch.Providers[0].Provider }) {
				return fmt.Errorf("challenge %s: alias-fqdn and alias-domain cannot be combined with more than one provider", ch.Type)
			}
		}
		// dns-persist-01 only needs a provider to install its records, which
		// can also be published by hand.
		if ch.Type == "dns-01" {
			for _, name := range cert.Names {
				if ch.Providers.For(name) == "" {
					return fmt.Errorf("challenge dns-01: no provider covers %q; list its domain on a provider line or add a provider without domains", name)
				}
			}
		}
	case "onion-csr-01":
		if len(ch.Providers) != 0 {
			return fmt.Errorf("challenge onion-csr-01: provider is only valid for dns challenges")
		}
		if ch.PropagationTimeout != nil {
			return fmt.Errorf("challenge onion-csr-01: propagation-timeout is only valid for dns challenges")
		}
		if !hasOnion || hasNonOnion {
			return fmt.Errorf("challenge onion-csr-01: all certificate names must be .onion domains")
		}
		if cert.Onion == nil || (len(cert.Onion.HSDirs) == 0 && len(cert.Onion.SecretKeys) == 0) {
			return fmt.Errorf("challenge onion-csr-01: requires an onion block with at least one hs-dir or secret-key")
		}
	default:
		return fmt.Errorf("challenge: unsupported type %q", ch.Type)
	}
	return nil
}

func validateProxyURL(raw string) error {
	if strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("%q must not contain whitespace", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return fmt.Errorf("%q: unsupported proxy scheme %q (supported: http, https, socks5, socks5h)", raw, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("%q: proxy URL must include a host", raw)
	}
	return nil
}

func validateOnion(cert *Certificate, hasOnion bool) []error {
	var errs []error
	o := cert.Onion
	if !hasOnion {
		errs = append(errs, fmt.Errorf("certificate %q: onion: certificate has no .onion names", cert.Name))
	}
	if len(o.HSDirs) == 0 && len(o.SecretKeys) == 0 && len(o.CAA) == 0 {
		errs = append(errs, fmt.Errorf("certificate %q: onion: block must set at least one hs-dir, secret-key, or caa", cert.Name))
	}
	for _, dir := range o.HSDirs {
		if !strings.HasPrefix(dir, "/") {
			errs = append(errs, fmt.Errorf("certificate %q: onion: hs-dir %q must be an absolute path", cert.Name, dir))
		}
	}
	for i := range o.SecretKeys {
		if err := validateSecretValue(&o.SecretKeys[i]); err != nil {
			errs = append(errs, fmt.Errorf("certificate %q: onion: secret-key: %w", cert.Name, err))
		}
	}
	for _, rec := range o.CAA {
		if !validCAATag(rec.Tag) {
			errs = append(errs, fmt.Errorf("certificate %q: onion: caa tag %q must be non-empty ASCII alphanumeric", cert.Name, rec.Tag))
		}
		if strings.ContainsAny(rec.Value, "\r\n") {
			errs = append(errs, fmt.Errorf("certificate %q: onion: caa value must not contain CR or LF", cert.Name))
		}
	}
	if len(o.CAA) > 0 && len(o.HSDirs) == 0 && len(o.SecretKeys) == 0 {
		errs = append(errs, fmt.Errorf("certificate %q: onion: caa requires at least one hs-dir or secret-key to sign in-band CAA", cert.Name))
	}
	return errs
}

func validCAATag(tag string) bool {
	if tag == "" {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func validateDeploy(d *Deploy) error {
	if d.Cert == "" && d.Chain == "" && d.Fullchain == "" && d.CredentialList == "" && d.Key == "" && d.CertDER == "" && d.KeyDER == "" {
		return fmt.Errorf("at least one of cert, chain, fullchain, credential-list, key, cert-der, key-der must be set")
	}
	for _, p := range []struct{ name, val string }{
		{"cert", d.Cert}, {"chain", d.Chain}, {"fullchain", d.Fullchain}, {"credential-list", d.CredentialList}, {"key", d.Key},
		{"cert-der", d.CertDER}, {"key-der", d.KeyDER},
	} {
		if p.val != "" && !strings.HasPrefix(p.val, "/") {
			return fmt.Errorf("%s: must be an absolute path, got %q", p.name, p.val)
		}
	}
	if (d.Key != "" || d.KeyDER != "") && d.Mode != nil && *d.Mode&0o117 != 0 {
		return fmt.Errorf("private-key mode must not permit other access or execution, got %#o", *d.Mode)
	}
	if d.Before != "" && d.After == "" {
		return fmt.Errorf("before hook requires an after hook for recovery")
	}
	return nil
}
