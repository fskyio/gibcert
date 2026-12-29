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
var directoryAliases = map[string]string{
	"https://acme.zerossl.com/v2/dv90/directory": "https://acme.zerossl.com/v2/DV90",
	"https://acme.zerossl.com/v2/dv90":           "https://acme.zerossl.com/v2/DV90",
}

// NormalizeDirectoryURL trims whitespace, lowercases scheme and host, removes
// redundant trailing slashes, and normalizes known CA directory aliases (such
// as ZeroSSL's /v2/DV90 vs /v2/DV90/directory) so comparisons match gibcert's
// built-in CA profiles.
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
				directory: NormalizeDirectoryURL(ca.Directory),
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
			directory: NormalizeDirectoryURL(ca.Directory),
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

// CertMagicSlug computes Caddy/CertMagic's directory slug for an ACME
// directory URL (e.g. "acme-v02.api.letsencrypt.org-directory").
func CertMagicSlug(directory string) string {
	u, err := url.Parse(strings.TrimSpace(directory))
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	host = strings.ReplaceAll(host, ":", "-")
	path := strings.Trim(strings.ToLower(u.Path), "/")
	if path == "" {
		return host
	}
	return host + "-" + strings.ReplaceAll(path, "/", "-")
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
	// Fallback: if the slug ends with "-directory", reconstruct https://<host>/directory.
	if strings.HasSuffix(slug, "-directory") {
		host := strings.TrimSuffix(slug, "-directory")
		if strings.Contains(host, ".") {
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
