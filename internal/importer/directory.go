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
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gitfield.org/fsky/gibcert/internal/config"
)

type knownACMECA struct {
	name      string
	directory string
	builtin   bool
}

var extraKnownCAs = []knownACMECA{
	{name: "google-staging", directory: "https://dv.acme-v02.test-api.pki.goog/directory"},
	{name: "buypass-staging", directory: "https://api.test4.buypass.no/acme/directory"},
}

// directoryAliases maps alternate CA directory URLs used by other ACME clients
// to the canonical directory URL used in gibcert's built-in CA profiles.
//
// The Let's Encrypt entries are its retired ACMEv1 endpoints. Certbot and
// dehydrated keep accounts created there under the v1 name and only symlink the
// v2 name to it, although the accounts now live at the v2 endpoint.
var directoryAliases = map[string]string{
	"https://acme.zerossl.com/v2/dv90/directory":         "https://acme.zerossl.com/v2/DV90",
	"https://acme.zerossl.com/v2/dv90":                   "https://acme.zerossl.com/v2/DV90",
	"https://acme-v01.api.letsencrypt.org/directory":     "https://acme-v02.api.letsencrypt.org/directory",
	"https://acme-staging.api.letsencrypt.org/directory": "https://acme-staging-v02.api.letsencrypt.org/directory",
}

// CanonicalDirectoryURL returns the directory URL to store and send requests
// to: the exact spelling of the matching CA profile (configured profiles
// first), the current URL of a known alias, or raw itself. A URL that matches
// nothing is kept as written because servers may care about a trailing slash.
func CanonicalDirectoryURL(raw string, cfg *config.Config) string {
	raw = strings.TrimSpace(raw)
	norm := NormalizeDirectoryURL(raw)
	if norm == "" {
		return ""
	}
	for _, ca := range allKnownCAs(cfg) {
		if NormalizeDirectoryURL(ca.directory) == norm {
			return ca.directory
		}
	}
	for _, canonical := range directoryAliases {
		if canonical == norm {
			return canonical
		}
	}
	return raw
}

// isRetiredAccountURL reports whether raw is an account URL of a retired
// ACMEv1 endpoint. The v2 endpoint reports another URL for the same account.
func isRetiredAccountURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Host) {
	case "acme-v01.api.letsencrypt.org", "acme-staging.api.letsencrypt.org":
		return true
	}
	return false
}

// NormalizeDirectoryURL trims whitespace, lowercases scheme and host, removes
// redundant trailing slashes, and normalizes known CA directory aliases (such
// as ZeroSSL's /v2/DV90 vs /v2/DV90/directory). The result is only meant for
// comparisons; use CanonicalDirectoryURL for a URL to store or request.
func NormalizeDirectoryURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	cleaned := u.String()
	if canonical, ok := directoryAliases[strings.ToLower(cleaned)]; ok {
		return canonical
	}
	return cleaned
}

func allKnownCAs(cfg *config.Config) []knownACMECA {
	var userCAs []*config.CA
	if cfg != nil {
		userCAs = cfg.CAs
	}
	profiles := config.CAProfiles(userCAs)
	builtins := config.CAProfiles(nil)
	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)

	var out []knownACMECA
	// Put user-defined CAs ahead of built-in profiles so custom overrides win.
	if cfg != nil {
		for _, ca := range cfg.CAs {
			if ca.Type != "acme" || ca.Directory == "" {
				continue
			}
			_, isBuiltin := builtins[ca.Name]
			out = append(out, knownACMECA{
				name:      ca.Name,
				directory: ca.Directory,
				builtin:   isBuiltin,
			})
		}
	}
	seen := map[string]bool{}
	for _, k := range out {
		seen[k.name] = true
	}
	for _, name := range names {
		if seen[name] {
			continue
		}
		ca := profiles[name]
		if ca.Type != "acme" || ca.Directory == "" {
			continue
		}
		_, isBuiltin := builtins[name]
		out = append(out, knownACMECA{
			name:      name,
			directory: ca.Directory,
			builtin:   isBuiltin,
		})
	}
	for _, extra := range extraKnownCAs {
		if !seen[extra.name] {
			out = append(out, extra)
		}
	}
	return out
}

// CAProfileForDirectory returns the CA profile name matching directory, and
// whether that profile is a gibcert built-in (requiring no custom ca block).
func CAProfileForDirectory(directory string, cfg *config.Config) (name string, builtin bool) {
	norm := NormalizeDirectoryURL(directory)
	if norm == "" {
		return "", false
	}
	for _, ca := range allKnownCAs(cfg) {
		if NormalizeDirectoryURL(ca.directory) == norm {
			return ca.name, ca.builtin
		}
	}
	return "", false
}

// DirectoryForHost resolves a bare ACME server host (as used by lego and older
// acme.sh installs) to a full ACME directory URL when known or configured.
func DirectoryForHost(host string, cfg *config.Config) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	// lego replaces ':' with '_' in server directory names (e.g. localhost_14000).
	colonHost := host
	if idx := strings.LastIndexByte(host, '_'); idx > 0 {
		portPart := host[idx+1:]
		if isDigits(portPart) {
			colonHost = host[:idx] + ":" + portPart
		}
	}
	for _, ca := range allKnownCAs(cfg) {
		u, err := url.Parse(ca.directory)
		if err != nil {
			continue
		}
		caHost := strings.ToLower(u.Host)
		if caHost == host || caHost == colonHost {
			return ca.directory
		}
	}
	return ""
}

// The replacements and removals CertMagic applies to storage key components.
var (
	certMagicReplacer = strings.NewReplacer(" ", "_", "+", "_plus_", "*", "wildcard_", ":", "-", "..", "")
	certMagicUnsafeRE = regexp.MustCompile(`[^\w@.-]`)
)

// CertMagicSlug computes Caddy/CertMagic's directory slug for an ACME
// directory URL (e.g. "acme-v02.api.letsencrypt.org-directory"). It must match
// CertMagic's ACMEIssuer.IssuerKey followed by KeyBuilder.Safe.
func CertMagicSlug(directory string) string {
	u, err := url.Parse(strings.TrimSpace(directory))
	if err != nil || u.Host == "" {
		return ""
	}
	key := u.Host
	if path := strings.Trim(strings.NewReplacer("/", "-", `\`, "-").Replace(u.Path), "-"); path != "" {
		key += "-" + path
	}
	key = certMagicReplacer.Replace(strings.TrimSpace(strings.ToLower(key)))
	return certMagicUnsafeRE.ReplaceAllLiteralString(key, "")
}

// DirectoryForCertMagicSlug maps a Caddy/CertMagic CA directory slug back to a
// canonical ACME directory URL.
func DirectoryForCertMagicSlug(slug string, cfg *config.Config) string {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		return ""
	}
	for _, ca := range allKnownCAs(cfg) {
		if CertMagicSlug(ca.directory) == slug {
			return ca.directory
		}
	}
	// Handle alias slugs such as ZeroSSL with a /directory suffix.
	for alias, canonical := range directoryAliases {
		if CertMagicSlug(alias) == slug {
			return canonical
		}
	}
	// Fallback: reconstruct https://<host>/directory. Slugs flatten ':' and '/'
	// to '-', so a hyphen after the last dot means a port or a longer path that
	// cannot be recovered.
	if host, ok := strings.CutSuffix(slug, "-directory"); ok {
		if dot := strings.LastIndexByte(host, '.'); dot >= 0 && !strings.Contains(host[dot:], "-") {
			return "https://" + host + "/directory"
		}
	}
	return ""
}

// DefaultAccountNameForDirectory returns a readable gibcert account state name
// derived from an ACME directory URL.
func DefaultAccountNameForDirectory(directory string, cfg *config.Config) string {
	if name, _ := CAProfileForDirectory(directory, cfg); name != "" {
		return name
	}
	u, err := url.Parse(strings.TrimSpace(directory))
	if err == nil && u.Host != "" {
		return sanitizeStateToken(strings.ToLower(u.Host))
	}
	return "imported"
}

func sanitizeStateToken(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		case r == ':', r == '/', r == '\\', r == '@', r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-")
	if out == "" || out == "." || out == ".." {
		return "imported"
	}
	return out
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
