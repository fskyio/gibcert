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

package preflight

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/onion"
	"gitfield.org/fsky/gibcert/internal/secrets"
)

func Check(cfg *config.Config) error {
	var errs []error
	if os.Geteuid() != 0 {
		for _, cert := range cfg.Certificates {
			for _, d := range cert.Deploys {
				if len(d.Hosts) != 0 {
					// Ownership of remote files is applied by the receiver as
					// the remote login user; this machine's privileges are
					// irrelevant.
					continue
				}
				if d.Owner != "" {
					errs = append(errs, fmt.Errorf("certificate %q deploy %q: owner %q requires root", cert.Name, d.Name, d.Owner))
				}
				if d.Group != "" {
					errs = append(errs, fmt.Errorf("certificate %q deploy %q: group %q requires root", cert.Name, d.Name, d.Group))
				}
			}
		}
		for _, e := range cfg.ECHs {
			for _, d := range e.Deploys {
				if len(d.Hosts) != 0 {
					continue
				}
				if d.Owner != "" {
					errs = append(errs, fmt.Errorf("ech %q deploy %q: owner %q requires root", e.Name, d.Name, d.Owner))
				}
				if d.Group != "" {
					errs = append(errs, fmt.Errorf("ech %q deploy %q: group %q requires root", e.Name, d.Name, d.Group))
				}
			}
		}
	}

	cas := config.CAProfiles(cfg.CAs)
	for _, cert := range cfg.Certificates {
		if cert.CA != "" {
			if ca := cas[cert.CA]; ca != nil && ca.Type == "local" {
				continue
			}
		}
		switch challengeType(cfg, cert) {
		case "http-01":
			listen := cert.Challenge.Listen
			webroot := cert.Challenge.Webroot
			if listen == "" && webroot == "" && cfg.GlobalChallenge != nil {
				listen = cfg.GlobalChallenge.Listen
				webroot = cfg.GlobalChallenge.Webroot
			}
			if listen != "" {
				if err := checkListen(cert.Name, "http-01", listen); err != nil {
					errs = append(errs, err)
				}
				continue
			}
			if err := checkWebroot(cert.Name, webroot); err != nil {
				errs = append(errs, err)
			}
		case "tls-alpn-01":
			if err := checkListen(cert.Name, "tls-alpn-01", cert.Challenge.Listen); err != nil {
				errs = append(errs, err)
			}
		}
		if cert.Onion != nil && (len(cert.Onion.HSDirs) > 0 || len(cert.Onion.SecretKeys) > 0) {
			errs = append(errs, checkOnionKeys(cert)...)
		}
	}
	return errors.Join(errs...)
}

// Warnings returns non-fatal configuration advisories surfaced by "gibcert check".
func Warnings(cfg *config.Config) []string {
	var warnings []string
	for _, e := range cfg.ECHs {
		if !certCoversHostname(cfg.Certificates, e.PublicName) {
			warnings = append(warnings, fmt.Sprintf("ech %q: public-name %q is not covered by any configured certificate (a valid TLS certificate for public-name is required for ECH retry_configs fallback)", e.Name, e.PublicName))
		}
	}
	warnings = append(warnings, onionWarnings(cfg)...)
	for _, cert := range cfg.Certificates {
		// Local CAs have no ACME issuers; other errors are up to validation.
		issuers, err := config.ACMEIssuersForCertificate(cfg, cert)
		if err != nil {
			continue
		}
		for _, account := range issuers {
			if err := config.CheckIssuing(cfg, account); err != nil {
				warnings = append(warnings, fmt.Sprintf("certificate %q: %v", cert.Name, err))
			}
		}
	}
	return warnings
}

func checkOnionKeys(cert *config.Certificate) []error {
	var errs []error
	found := map[string]bool{}
	hasDynamic := false

	for _, dir := range cert.Onion.HSDirs {
		k, err := onion.LoadFromHSDir(dir)
		if err != nil {
			errs = append(errs, fmt.Errorf("certificate %q: onion %w", cert.Name, err))
			continue
		}
		found[k.Address()] = true
	}

	for _, sk := range cert.Onion.SecretKeys {
		switch {
		case len(sk.Command) > 0:
			// Do not execute external secret commands during static preflight.
			hasDynamic = true
		case sk.SystemdCredential != "" && os.Getenv("CREDENTIALS_DIRECTORY") == "":
			hasDynamic = true
		case sk.Env != "":
			if _, ok := os.LookupEnv(sk.Env); !ok {
				hasDynamic = true
				continue
			}
			k, err := onion.LoadFromSecretSource(context.Background(), secretSourceFromValue(sk))
			if err != nil {
				errs = append(errs, fmt.Errorf("certificate %q: onion secret-key: %w", cert.Name, err))
				continue
			}
			found[k.Address()] = true
		default:
			k, err := onion.LoadFromSecretSource(context.Background(), secretSourceFromValue(sk))
			if err != nil {
				errs = append(errs, fmt.Errorf("certificate %q: onion secret-key: %w", cert.Name, err))
				continue
			}
			found[k.Address()] = true
		}
	}

	if hasDynamic || len(errs) > 0 {
		return errs
	}

	seenRoot := map[string]bool{}
	var foundList []string
	for addr := range found {
		foundList = append(foundList, addr)
	}
	sort.Strings(foundList)

	for _, name := range cert.Names {
		if !onion.IsOnionName(name) {
			continue
		}
		root, err := onion.Root(name)
		if err != nil || seenRoot[root] {
			continue
		}
		seenRoot[root] = true
		if !found[root] {
			if len(foundList) > 0 {
				errs = append(errs, fmt.Errorf("certificate %q: configured onion keys (%s) do not match .onion address %s", cert.Name, strings.Join(foundList, ", "), root))
			} else {
				errs = append(errs, fmt.Errorf("certificate %q: no onion key found for .onion address %s", cert.Name, root))
			}
		}
	}
	return errs
}

func secretSourceFromValue(v config.SecretValue) secrets.Source {
	return secrets.Source{
		File:              v.File,
		Value:             v.Value,
		Env:               v.Env,
		Command:           v.Command,
		SystemdCredential: v.SystemdCredential,
	}
}

func onionWarnings(cfg *config.Config) []string {
	var warnings []string
	cas := config.CAProfiles(cfg.CAs)
	accountOnionRoots := map[string]map[string]bool{}
	warnedEmail := map[string]bool{}

	for _, cert := range cfg.Certificates {
		if cert.CA != "" {
			if ca := cas[cert.CA]; ca != nil && ca.Type == "local" {
				continue
			}
		}
		var roots []string
		seenRoot := map[string]bool{}
		hasNonOnion := false
		for _, name := range cert.Names {
			if onion.IsOnionName(name) {
				root, err := onion.Root(name)
				if err == nil && !seenRoot[root] {
					seenRoot[root] = true
					roots = append(roots, root)
				}
			} else {
				hasNonOnion = true
			}
		}
		if len(roots) == 0 {
			continue
		}

		warnings = append(warnings, fmt.Sprintf("certificate %q: ACME certificates for .onion names may be published to Certificate Transparency logs, exposing the hidden service publicly (use a local CA for private services; RFC 9799 section 8.9)", cert.Name))
		if hasNonOnion {
			warnings = append(warnings, fmt.Sprintf("certificate %q: mixes .onion and non-.onion names in one certificate, linking the hidden service to those clearnet names", cert.Name))
		}

		account, err := config.ACMEAccountForCertificate(cfg, cert)
		if err != nil {
			continue
		}
		if account.Proxy == "" {
			warnings = append(warnings, fmt.Sprintf("certificate %q: ACME issuer %q has no proxy configured; consider routing ACME traffic over Tor (proxy socks5h://127.0.0.1:9050) per RFC 9799 section 8.9", cert.Name, account.Name))
		}
		if account.Email != "" && !warnedEmail[account.Name] {
			warnedEmail[account.Name] = true
			warnings = append(warnings, fmt.Sprintf("account %q: sets an email contact while issuing for .onion names; consider omitting or using a pseudonymous address per RFC 9799 section 8.9.2", account.Name))
		}
		if accountOnionRoots[account.Name] == nil {
			accountOnionRoots[account.Name] = map[string]bool{}
		}
		for _, r := range roots {
			accountOnionRoots[account.Name][r] = true
		}
	}

	var sharedAccounts []string
	for acct, roots := range accountOnionRoots {
		if len(roots) > 1 {
			sharedAccounts = append(sharedAccounts, acct)
		}
	}
	sort.Strings(sharedAccounts)
	for _, acct := range sharedAccounts {
		warnings = append(warnings, fmt.Sprintf("account %q: shared by %d distinct .onion services; use separate ACME accounts to prevent CA correlation per RFC 9799 section 8.9.3", acct, len(accountOnionRoots[acct])))
	}

	return warnings
}

func certCoversHostname(certs []*config.Certificate, hostname string) bool {
	target := strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, c := range certs {
		for _, n := range c.Names {
			cand := strings.ToLower(strings.TrimSuffix(n, "."))
			if cand == target {
				return true
			}
			if strings.HasPrefix(cand, "*.") {
				suffix := cand[1:] // ".example.com"
				if strings.HasSuffix(target, suffix) {
					prefix := strings.TrimSuffix(target, suffix)
					if prefix != "" && !strings.Contains(prefix, ".") {
						return true
					}
				}
			}
		}
	}
	return false
}

func checkListen(certName, chType, listen string) error {
	if _, _, err := net.SplitHostPort(listen); err != nil {
		return fmt.Errorf("certificate %q: %s listen %q: %w", certName, chType, listen, err)
	}
	return nil
}

func challengeType(cfg *config.Config, cert *config.Certificate) string {
	if cert.Challenge.Type != "" {
		return cert.Challenge.Type
	}
	if cfg.GlobalChallenge != nil {
		return cfg.GlobalChallenge.Type
	}
	return ""
}

func checkWebroot(certName, webroot string) error {
	info, err := os.Stat(webroot)
	if err != nil {
		return fmt.Errorf("certificate %q: http-01 webroot %q: %w", certName, webroot, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("certificate %q: http-01 webroot %q is not a directory", certName, webroot)
	}
	challengeDir := filepath.Join(webroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0o755); err != nil {
		return fmt.Errorf("certificate %q: create http-01 challenge dir %q: %w", certName, challengeDir, err)
	}
	tmp, err := os.CreateTemp(challengeDir, ".gibcert-check-*")
	if err != nil {
		return fmt.Errorf("certificate %q: http-01 challenge dir %q is not writable: %w", certName, challengeDir, err)
	}
	name := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("certificate %q: close http-01 preflight file %q: %w", certName, name, err)
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("certificate %q: remove http-01 preflight file %q: %w", certName, name, err)
	}
	return nil
}
