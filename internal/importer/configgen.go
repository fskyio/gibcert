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

package importer

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"gitfield.org/fsky/gibcert/internal/config"
)

// ConfigSnippetAccount holds the fields needed to render a starter scfg account
// block.
type ConfigSnippetAccount struct {
	Name      string
	Directory string
	Email     string
}

// ConfigSnippetCert holds the fields needed to render a starter scfg
// certificate block.
type ConfigSnippetCert struct {
	Name      string
	Account   string
	Directory string
	CertPEM   []byte
}

// RenderConfigSnippet generates a starter gibcert.scfg fragment for imported
// accounts and certificates. The output is meant to be reviewed and edited by
// the operator (for challenge and deploy settings); it never contains secrets.
// Accounts and certificates that cfg already defines are only named in a
// comment, so the fragment can be appended to that config.
func RenderConfigSnippet(accounts []ConfigSnippetAccount, certs []ConfigSnippetCert, cfg *config.Config) string {
	if len(accounts) == 0 && len(certs) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("# Starter gibcert configuration for imported state.\n")
	b.WriteString("# Review carefully, add challenge and deploy blocks, then run `gibcert check`.\n")
	accounts, certs, configured := splitConfigured(accounts, certs, cfg)
	if len(configured) > 0 {
		fmt.Fprintf(&b, "# Already configured: %s\n", strings.Join(configured, ", "))
	}

	// Collect any custom (non-built-in, not already configured) ACME CAs so
	// account/certificate blocks can reference them by name.
	existingCAs := map[string]bool{}
	if cfg != nil {
		for _, ca := range cfg.CAs {
			existingCAs[ca.Name] = true
		}
	}
	type customCA struct {
		name      string
		directory string
	}
	customByDir := map[string]string{}
	var customCAs []customCA
	usedCANames := map[string]bool{}
	for name := range config.CAProfiles(nil) {
		usedCANames[name] = true
	}
	for name := range existingCAs {
		usedCANames[name] = true
	}

	resolveCA := func(dir string) string {
		norm := NormalizeDirectoryURL(dir)
		if norm == "" {
			return ""
		}
		if name, builtin := CAProfileForDirectory(norm, cfg); name != "" {
			if builtin || existingCAs[name] {
				return name
			}
			// Known non-builtin CA (e.g. google-staging or buypass-staging):
			// emit a ca block for it unless already emitted.
			if existing, ok := customByDir[norm]; ok {
				return existing
			}
			customByDir[norm] = name
			usedCANames[name] = true
			customCAs = append(customCAs, customCA{name: name, directory: strings.TrimSpace(dir)})
			return name
		}
		if existing, ok := customByDir[norm]; ok {
			return existing
		}
		base := DefaultAccountNameForDirectory(norm, cfg)
		caName := base
		for i := 2; usedCANames[caName]; i++ {
			caName = fmt.Sprintf("%s-%d", base, i)
		}
		customByDir[norm] = caName
		usedCANames[caName] = true
		customCAs = append(customCAs, customCA{name: caName, directory: strings.TrimSpace(dir)})
		return caName
	}

	accountCAs := make([]string, len(accounts))
	for i, a := range accounts {
		accountCAs[i] = resolveCA(a.Directory)
	}
	certCAs := make([]string, len(certs))
	for i, c := range certs {
		if c.Account == "" {
			certCAs[i] = resolveCA(c.Directory)
		} else if strings.HasPrefix(c.Account, "ca:") {
			certCAs[i] = strings.TrimPrefix(c.Account, "ca:")
			_ = resolveCA(c.Directory)
		}
	}

	sort.Slice(customCAs, func(i, j int) bool { return customCAs[i].name < customCAs[j].name })
	for _, ca := range customCAs {
		b.WriteString("\nca ")
		b.WriteString(quoteSCFG(ca.name))
		b.WriteString(" {\n")
		b.WriteString("  type acme\n")
		b.WriteString("  directory ")
		b.WriteString(quoteSCFG(ca.directory))
		b.WriteString("\n}\n")
	}

	for i, a := range accounts {
		if strings.HasPrefix(a.Name, "ca:") {
			caName := strings.TrimPrefix(a.Name, "ca:")
			if len(certs) == 0 {
				fmt.Fprintf(&b, "\n# Implicit account %s needs no account block; reference `ca %s` in certificate blocks.\n", a.Name, quoteSCFG(caName))
			}
			continue
		}
		b.WriteString("\naccount ")
		b.WriteString(quoteSCFG(a.Name))
		b.WriteString(" {\n")
		if caName := accountCAs[i]; caName != "" {
			b.WriteString("  ca ")
			b.WriteString(quoteSCFG(caName))
			b.WriteString("\n")
		} else {
			b.WriteString("  # TODO: set ca NAME (e.g. ca letsencrypt)\n")
		}
		if a.Email != "" {
			b.WriteString("  email ")
			b.WriteString(quoteSCFG(a.Email))
			b.WriteString("\n")
		}
		b.WriteString("}\n")
	}

	for i, c := range certs {
		b.WriteString("\ncertificate ")
		b.WriteString(quoteSCFG(c.Name))
		b.WriteString(" {\n")
		switch {
		case strings.HasPrefix(c.Account, "ca:"):
			b.WriteString("  ca ")
			b.WriteString(quoteSCFG(strings.TrimPrefix(c.Account, "ca:")))
			b.WriteString("\n")
		case c.Account != "":
			b.WriteString("  account ")
			b.WriteString(quoteSCFG(c.Account))
			b.WriteString("\n")
		case certCAs[i] != "":
			b.WriteString("  ca ")
			b.WriteString(quoteSCFG(certCAs[i]))
			b.WriteString("\n")
		default:
			b.WriteString("  # TODO: set account NAME or ca NAME\n")
		}

		if leaf, err := parseSingleCert(c.CertPEM); err == nil {
			names := certNames(leaf)
			if len(names) > 0 {
				b.WriteString("  names")
				for _, n := range names {
					b.WriteByte(' ')
					b.WriteString(quoteSCFG(n))
				}
				b.WriteByte('\n')
			}
			if keyType, curve, bits, ok := KeyConfigForPublicKey(leaf.PublicKey); ok {
				b.WriteString("  key {\n")
				b.WriteString("    type ")
				b.WriteString(quoteSCFG(keyType))
				b.WriteByte('\n')
				if curve != "" {
					b.WriteString("    curve ")
					b.WriteString(quoteSCFG(curve))
					b.WriteByte('\n')
				}
				if bits > 0 {
					fmt.Fprintf(&b, "    bits %d\n", bits)
				}
				b.WriteString("  }\n")
			}
		}
		b.WriteString("  # TODO: configure challenge (e.g. http-01 or dns-01) and deploy targets\n")
		b.WriteString("}\n")
	}

	return b.String()
}

// splitConfigured separates the items cfg already defines from those that still
// need a block, returning the former as quoted labels.
func splitConfigured(accounts []ConfigSnippetAccount, certs []ConfigSnippetCert, cfg *config.Config) ([]ConfigSnippetAccount, []ConfigSnippetCert, []string) {
	if cfg == nil {
		return accounts, certs, nil
	}
	var configured []string
	var newAccounts []ConfigSnippetAccount
	for _, a := range accounts {
		if slices.ContainsFunc(cfg.Accounts, func(c *config.Account) bool { return c.Name == a.Name }) {
			configured = append(configured, "account "+quoteSCFG(a.Name))
			continue
		}
		newAccounts = append(newAccounts, a)
	}
	var newCerts []ConfigSnippetCert
	for _, c := range certs {
		if slices.ContainsFunc(cfg.Certificates, func(cc *config.Certificate) bool { return cc.Name == c.Name }) {
			configured = append(configured, "certificate "+quoteSCFG(c.Name))
			continue
		}
		newCerts = append(newCerts, c)
	}
	return newAccounts, newCerts, configured
}

func quoteSCFG(s string) string {
	if s == "" {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == '"' || c == '\'' || c == '\\' || c == '{' || c == '}' || c == '#' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}
