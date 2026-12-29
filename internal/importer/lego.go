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
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

type LegoOptions struct {
	Path     string
	Only     []string
	Name     string
	Accounts bool
	Certs    bool
	DryRun   bool
	Force    bool
	Now      time.Time
}

func ImportLego(store *storage.Store, opts LegoOptions) ([]Result, error) {
	rep, err := ImportClient(context.Background(), store, ClientOptions{
		Client:   "lego",
		Path:     opts.Path,
		Accounts: opts.Accounts,
		Certs:    opts.Certs,
		Only:     opts.Only,
		Name:     opts.Name,
		DryRun:   opts.DryRun,
		Force:    opts.Force,
		Now:      opts.Now,
	})
	if err != nil {
		return nil, err
	}
	return rep.Results, nil
}

func looksLikeLego(root string) bool {
	certsDir := filepath.Join(root, "certificates")
	if entries, err := os.ReadDir(certsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".key") {
				base := strings.TrimSuffix(e.Name(), ".key")
				if fileExists(filepath.Join(certsDir, base+".crt")) {
					return true
				}
			}
		}
	}
	accountsDir := filepath.Join(root, "accounts")
	if servers, err := os.ReadDir(accountsDir); err == nil {
		for _, srv := range servers {
			if !srv.IsDir() || strings.HasPrefix(srv.Name(), ".") {
				continue
			}
			users, err := os.ReadDir(filepath.Join(accountsDir, srv.Name()))
			if err != nil {
				continue
			}
			for _, u := range users {
				if !u.IsDir() || strings.HasPrefix(u.Name(), ".") {
					continue
				}
				userDir := filepath.Join(accountsDir, srv.Name(), u.Name())
				if dirExists(filepath.Join(userDir, "keys")) ||
					fileExists(filepath.Join(userDir, "account.json")) ||
					findLegoAccountKey(userDir, u.Name()) != "" {
					return true
				}
			}
		}
	}
	return false
}

type legoAccountJSON struct {
	Email        string `json:"email"`
	Server       string `json:"server"`
	Registration *struct {
		URI        string   `json:"uri"`
		AccountURL string   `json:"accountURL"`
		Status     string   `json:"status"`
		Contact    []string `json:"contact"`
		Body       struct {
			Status  string   `json:"status"`
			Contact []string `json:"contact"`
		} `json:"body"`
	} `json:"registration"`
}

type legoCertJSON struct {
	CertURL       string `json:"certUrl"`
	CertStableURL string `json:"certStableUrl"`
}

func discoverLego(root string, cfg *config.Config) (*Discovery, error) {
	certsDir := filepath.Join(root, "certificates")
	accountsDir := filepath.Join(root, "accounts")
	hasCerts := dirExists(certsDir)
	hasAccounts := dirExists(accountsDir)
	if !hasCerts && !hasAccounts {
		return nil, fmt.Errorf("import lego: %s does not contain a certificates/ or accounts/ directory", root)
	}

	disc := &Discovery{Client: "lego", Root: root}

	hostDirectories := map[string]string{}

	if hasAccounts {
		servers, err := os.ReadDir(accountsDir)
		if err != nil {
			return nil, fmt.Errorf("import lego: read accounts directory: %w", err)
		}
		sort.Slice(servers, func(i, j int) bool { return servers[i].Name() < servers[j].Name() })
		for _, srv := range servers {
			if srv.Type()&os.ModeSymlink != 0 || !srv.IsDir() || strings.HasPrefix(srv.Name(), ".") {
				continue
			}
			srvDir := filepath.Join(accountsDir, srv.Name())
			users, err := os.ReadDir(srvDir)
			if err != nil {
				continue
			}
			sort.Slice(users, func(i, j int) bool { return users[i].Name() < users[j].Name() })
			for _, u := range users {
				if u.Type()&os.ModeSymlink != 0 || !u.IsDir() || strings.HasPrefix(u.Name(), ".") {
					continue
				}
				userDir := filepath.Join(srvDir, u.Name())
				keyPath := findLegoAccountKey(userDir, u.Name())
				if keyPath == "" {
					continue
				}

				sourceID := srv.Name() + "/" + u.Name()
				cand := AccountCandidate{SourceID: sourceID}
				keyRaw, err := os.ReadFile(keyPath)
				if err != nil {
					cand.LoadError = fmt.Sprintf("read account key: %v", err)
					disc.Accounts = append(disc.Accounts, cand)
					continue
				}

				var accountURL, email, status, directory string
				if metaBytes, err := os.ReadFile(filepath.Join(userDir, "account.json")); err == nil {
					var aj legoAccountJSON
					if err := json.Unmarshal(metaBytes, &aj); err == nil {
						email = strings.TrimSpace(aj.Email)
						directory = strings.TrimSpace(aj.Server)
						if aj.Registration != nil {
							accountURL = strings.TrimSpace(aj.Registration.URI)
							if accountURL == "" {
								accountURL = strings.TrimSpace(aj.Registration.AccountURL)
							}
							status = strings.TrimSpace(aj.Registration.Body.Status)
							if status == "" {
								status = strings.TrimSpace(aj.Registration.Status)
							}
							if e := firstMailto(aj.Registration.Body.Contact); e != "" {
								email = e
							} else if e := firstMailto(aj.Registration.Contact); e != "" {
								email = e
							}
						}
					}
				}
				if email == "" && strings.Contains(u.Name(), "@") {
					email = u.Name()
				}

				if directory == "" {
					directory = DirectoryForHost(srv.Name(), cfg)
				}
				if directory == "" && accountURL != "" {
					if parsed, err := url.Parse(accountURL); err == nil && parsed.Host != "" {
						directory = DirectoryForHost(parsed.Host, cfg)
					}
				}
				if directory != "" {
					if parsed, err := url.Parse(directory); err == nil && parsed.Host != "" {
						hostDirectories[strings.ToLower(parsed.Host)] = directory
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
		entries, err := os.ReadDir(certsDir)
		if err != nil {
			return nil, fmt.Errorf("import lego: read certificates directory: %w", err)
		}
		var bases []string
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".key") {
				continue
			}
			base := strings.TrimSuffix(e.Name(), ".key")
			if !fileExists(filepath.Join(certsDir, base+".crt")) {
				continue
			}
			bases = append(bases, base)
		}
		sort.Strings(bases)

		for _, base := range bases {
			cand := CertCandidate{
				SourceID:    base,
				DefaultName: base,
			}
			crtPEM, err := os.ReadFile(filepath.Join(certsDir, base+".crt"))
			if err != nil {
				cand.LoadError = fmt.Sprintf("read cert: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}
			keyPEM, err := os.ReadFile(filepath.Join(certsDir, base+".key"))
			if err != nil {
				cand.LoadError = fmt.Sprintf("read key: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}

			var leafPEM, chainPEM []byte
			issuerPath := filepath.Join(certsDir, base+".issuer.crt")
			if fileExists(issuerPath) {
				issuerPEM, err := os.ReadFile(issuerPath)
				if err != nil {
					cand.LoadError = fmt.Sprintf("read issuer: %v", err)
					disc.Certs = append(disc.Certs, cand)
					continue
				}
				first, rest, err := splitFirstCert(crtPEM)
				if err != nil {
					cand.LoadError = fmt.Sprintf("parse cert: %v", err)
					disc.Certs = append(disc.Certs, cand)
					continue
				}
				leafPEM = first
				// Standard lego writes fullchain (leaf + intermediates) to <domain>.crt
				// and a copy of the issuer chain to <domain>.issuer.crt. Only use
				// issuerPEM when <domain>.crt contains just the leaf.
				if len(bytes.TrimSpace(rest)) > 0 {
					chainPEM = rest
				} else {
					chainPEM = issuerPEM
				}
			} else {
				leafPEM, chainPEM, err = SplitFullchainPEM(crtPEM)
				if err != nil {
					cand.LoadError = fmt.Sprintf("parse cert: %v", err)
					disc.Certs = append(disc.Certs, cand)
					continue
				}
			}

			directory := ""
			if metaBytes, err := os.ReadFile(filepath.Join(certsDir, base+".json")); err == nil {
				var cj legoCertJSON
				if err := json.Unmarshal(metaBytes, &cj); err == nil {
					certURL := cj.CertStableURL
					if certURL == "" {
						certURL = cj.CertURL
					}
					if parsed, err := url.Parse(certURL); err == nil && parsed.Host != "" {
						directory = DirectoryForHost(parsed.Host, cfg)
						if directory == "" {
							directory = hostDirectories[strings.ToLower(parsed.Host)]
						}
					}
				}
			}

			cand.Material = CertMaterial{
				Source:     base,
				Name:       base,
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

func findLegoAccountKey(userDir, userName string) string {
	// lego v4 stores keys under <userDir>/keys/<user>.key; lego v5 stores them
	// directly under <userDir>/<user>.key.
	for _, dir := range []string{filepath.Join(userDir, "keys"), userDir} {
		preferred := filepath.Join(dir, userName+".key")
		if fileExists(preferred) {
			return preferred
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var keys []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".key") {
				keys = append(keys, filepath.Join(dir, e.Name()))
			}
		}
		if len(keys) == 1 {
			return keys[0]
		}
	}
	return ""
}

func splitFirstCert(pemBytes []byte) (first []byte, rest []byte, err error) {
	block, tail := pem.Decode(pemBytes)
	if block == nil {
		return nil, nil, errors.New("no PEM block found")
	}
	if block.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("unexpected PEM type %q", block.Type)
	}
	first = pem.EncodeToMemory(block)
	rest = append([]byte{}, tail...)
	return first, rest, nil
}
