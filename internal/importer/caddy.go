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
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gitfield.org/fsky/gibcert/internal/config"
)

type caddyAccountJSON struct {
	Status   string   `json:"status"`
	Contact  []string `json:"contact"`
	Location string   `json:"location"`
	URI      string   `json:"uri"`
}

type caddyCertJSON struct {
	IssuerData struct {
		CA string `json:"ca"`
	} `json:"issuer_data"`
}

// caddyDirectories maps CertMagic CA slugs to the ACME directory URL recorded
// in their certificate metadata. The slug alone flattens ports and paths, so a
// custom CA cannot be recovered from it. A recorded URL is used only when it
// yields the slug it is stored under.
func caddyDirectories(certsDir string, cfg *config.Config) map[string]string {
	out := map[string]string{}
	cas, err := os.ReadDir(certsDir)
	if err != nil {
		return out
	}
	for _, ca := range cas {
		if !ca.IsDir() || strings.HasPrefix(ca.Name(), ".") {
			continue
		}
		domains, err := os.ReadDir(filepath.Join(certsDir, ca.Name()))
		if err != nil {
			continue
		}
		for _, d := range domains {
			if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(certsDir, ca.Name(), d.Name(), d.Name()+".json"))
			if err != nil {
				continue
			}
			var cj caddyCertJSON
			if json.Unmarshal(raw, &cj) != nil || CertMagicSlug(cj.IssuerData.CA) != strings.ToLower(ca.Name()) {
				continue
			}
			out[ca.Name()] = CanonicalDirectoryURL(cj.IssuerData.CA, cfg)
			break
		}
	}
	return out
}

func looksLikeCaddy(root string) bool {
	acmeDir := filepath.Join(root, "acme")
	if entries, err := os.ReadDir(acmeDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if dirExists(filepath.Join(acmeDir, e.Name(), "users")) ||
				dirExists(filepath.Join(acmeDir, e.Name(), "challenge_tokens")) {
				return true
			}
		}
	}
	certsDir := filepath.Join(root, "certificates")
	if cas, err := os.ReadDir(certsDir); err == nil {
		for _, ca := range cas {
			if !ca.IsDir() || strings.HasPrefix(ca.Name(), ".") {
				continue
			}
			domains, err := os.ReadDir(filepath.Join(certsDir, ca.Name()))
			if err != nil {
				continue
			}
			for _, d := range domains {
				if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
					continue
				}
				domDir := filepath.Join(certsDir, ca.Name(), d.Name())
				if fileExists(filepath.Join(domDir, d.Name()+".crt")) && fileExists(filepath.Join(domDir, d.Name()+".key")) {
					return true
				}
			}
		}
	}
	return false
}

func discoverCaddy(root string, cfg *config.Config) (*Discovery, error) {
	acmeDir := filepath.Join(root, "acme")
	certsDir := filepath.Join(root, "certificates")
	hasACME := dirExists(acmeDir)
	hasCerts := dirExists(certsDir)
	if !hasACME && !hasCerts {
		return nil, fmt.Errorf("import caddy: %s does not contain an acme/ or certificates/ directory", root)
	}

	disc := &Discovery{Client: "caddy", Root: root}
	caSlugAccounts := map[string][]string{}
	recorded := caddyDirectories(certsDir, cfg)
	directoryFor := func(slug string) string {
		if directory := recorded[slug]; directory != "" {
			return directory
		}
		return DirectoryForCertMagicSlug(slug, cfg)
	}

	if hasACME {
		cas, err := os.ReadDir(acmeDir)
		if err != nil {
			return nil, fmt.Errorf("import caddy: read acme directory: %w", err)
		}
		sort.Slice(cas, func(i, j int) bool { return cas[i].Name() < cas[j].Name() })
		for _, ca := range cas {
			if ca.Type()&os.ModeSymlink != 0 || !ca.IsDir() || strings.HasPrefix(ca.Name(), ".") {
				continue
			}
			usersDir := filepath.Join(acmeDir, ca.Name(), "users")
			users, err := os.ReadDir(usersDir)
			if err != nil {
				continue
			}
			sort.Slice(users, func(i, j int) bool { return users[i].Name() < users[j].Name() })
			for _, u := range users {
				if u.Type()&os.ModeSymlink != 0 || !u.IsDir() || strings.HasPrefix(u.Name(), ".") {
					continue
				}
				userDir := filepath.Join(usersDir, u.Name())
				keyPath := findSingleFileBySuffix(userDir, u.Name()+".key", ".key")
				if keyPath == "" {
					continue
				}

				sourceID := ca.Name() + "/" + u.Name()
				caSlugAccounts[ca.Name()] = append(caSlugAccounts[ca.Name()], sourceID)
				cand := AccountCandidate{SourceID: sourceID}

				keyRaw, err := os.ReadFile(keyPath)
				if err != nil {
					cand.LoadError = fmt.Sprintf("read account key: %v", err)
					disc.Accounts = append(disc.Accounts, cand)
					continue
				}

				var accountURL, email, status string
				if metaPath := findSingleFileBySuffix(userDir, u.Name()+".json", ".json"); metaPath != "" {
					if rawJSON, err := os.ReadFile(metaPath); err == nil {
						var aj caddyAccountJSON
						if err := json.Unmarshal(rawJSON, &aj); err == nil {
							status = strings.TrimSpace(aj.Status)
							email = firstMailto(aj.Contact)
							if aj.Location != "" {
								accountURL = strings.TrimSpace(aj.Location)
							} else if aj.URI != "" {
								accountURL = strings.TrimSpace(aj.URI)
							}
						}
					}
				}
				if email == "" && strings.Contains(u.Name(), "@") {
					email = u.Name()
				}

				directory := directoryFor(ca.Name())
				if directory == "" && accountURL != "" {
					if parsed, err := url.Parse(accountURL); err == nil && parsed.Host != "" {
						directory = DirectoryForHost(parsed.Host, cfg)
					}
				}

				cand.Material = AccountMaterial{
					Source:    sourceID,
					KeyRaw:    keyRaw,
					Directory: directory,
					Email:     email,
					URL:       accountURL,
					Status:    status,
				}
				disc.Accounts = append(disc.Accounts, cand)
			}
		}
	}

	if hasCerts {
		type rawCert struct {
			caSlug string
			domain string
			dir    string
		}
		var found []rawCert
		cas, err := os.ReadDir(certsDir)
		if err != nil {
			return nil, fmt.Errorf("import caddy: read certificates directory: %w", err)
		}
		sort.Slice(cas, func(i, j int) bool { return cas[i].Name() < cas[j].Name() })
		for _, ca := range cas {
			if ca.Type()&os.ModeSymlink != 0 || !ca.IsDir() || strings.HasPrefix(ca.Name(), ".") {
				continue
			}
			domains, err := os.ReadDir(filepath.Join(certsDir, ca.Name()))
			if err != nil {
				continue
			}
			sort.Slice(domains, func(i, j int) bool { return domains[i].Name() < domains[j].Name() })
			for _, d := range domains {
				if d.Type()&os.ModeSymlink != 0 || !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
					continue
				}
				domDir := filepath.Join(certsDir, ca.Name(), d.Name())
				if !fileExists(filepath.Join(domDir, d.Name()+".crt")) || !fileExists(filepath.Join(domDir, d.Name()+".key")) {
					continue
				}
				found = append(found, rawCert{
					caSlug: ca.Name(),
					domain: d.Name(),
					dir:    domDir,
				})
			}
		}

		domainCounts := map[string]int{}
		for _, f := range found {
			domainCounts[f.domain]++
		}
		for _, f := range found {
			sourceID := f.domain
			defaultName := f.domain
			if domainCounts[f.domain] > 1 {
				sourceID = f.caSlug + "/" + f.domain
				defaultName = sanitizeStateToken(f.domain + "-" + f.caSlug)
			}
			acctSourceID := ""
			if accts := caSlugAccounts[f.caSlug]; len(accts) == 1 {
				acctSourceID = accts[0]
			}
			cand := CertCandidate{
				SourceID:        sourceID,
				DefaultName:     defaultName,
				AccountSourceID: acctSourceID,
				ForeignIssuer:   len(caSlugAccounts[f.caSlug]) == 0,
			}
			crtPEM, err := os.ReadFile(filepath.Join(f.dir, f.domain+".crt"))
			if err != nil {
				cand.LoadError = fmt.Sprintf("read cert: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}
			keyPEM, err := os.ReadFile(filepath.Join(f.dir, f.domain+".key"))
			if err != nil {
				cand.LoadError = fmt.Sprintf("read key: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}
			leafPEM, chainPEM, err := SplitFullchainPEM(crtPEM)
			if err != nil {
				cand.LoadError = fmt.Sprintf("parse cert: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}
			directory := directoryFor(f.caSlug)
			cand.Material = CertMaterial{
				Source:     sourceID,
				Name:       defaultName,
				CertPEM:    leafPEM,
				ChainPEM:   chainPEM,
				KeyPEM:     keyPEM,
				Directory:  directory,
				IssuerType: "imported",
			}
			disc.Certs = append(disc.Certs, cand)
		}
	}

	return disc, nil
}

func findSingleFileBySuffix(dir, preferredName, suffix string) string {
	preferred := filepath.Join(dir, preferredName)
	if fileExists(preferred) {
		return preferred
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var matches []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), suffix) {
			matches = append(matches, filepath.Join(dir, e.Name()))
		}
	}
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}
