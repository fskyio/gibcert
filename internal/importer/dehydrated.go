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
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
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

type DehydratedOptions struct {
	Path     string
	Only     []string
	Name     string
	Accounts bool
	Certs    bool
	DryRun   bool
	Force    bool
	Now      time.Time
}

var dehydratedCAs = map[string]string{
	"letsencrypt":      "https://acme-v02.api.letsencrypt.org/directory",
	"letsencrypt-test": "https://acme-staging-v02.api.letsencrypt.org/directory",
	"buypass":          "https://api.buypass.com/acme/directory",
	"buypass-test":     "https://api.test4.buypass.no/acme/directory",
	"zerossl":          "https://acme.zerossl.com/v2/DV90",
	"google":           "https://dv.acme-v02.api.pki.goog/directory",
	"google-test":      "https://dv.acme-v02.test-api.pki.goog/directory",
}

func ImportDehydrated(store *storage.Store, opts DehydratedOptions) ([]Result, error) {
	rep, err := ImportClient(context.Background(), store, ClientOptions{
		Client:   "dehydrated",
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

func looksLikeDehydrated(root string) bool {
	if dirExists(filepath.Join(root, "certs")) {
		return true
	}
	accountsDir := filepath.Join(root, "accounts")
	if !dirExists(accountsDir) {
		return false
	}
	entries, err := os.ReadDir(accountsDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if fileExists(filepath.Join(accountsDir, e.Name(), "account_key.pem")) {
			return true
		}
	}
	return false
}

type dehydratedAccountIDJSON struct {
	ID  string `json:"id"`
	URI string `json:"uri"`
}

type dehydratedRegInfoJSON struct {
	Status    string   `json:"status"`
	Contact   []string `json:"contact"`
	CreatedAt string   `json:"createdAt"`
}

func discoverDehydrated(root string, _ *config.Config) (*Discovery, error) {
	certsDir := filepath.Join(root, "certs")
	accountsDir := filepath.Join(root, "accounts")
	hasCerts := dirExists(certsDir)
	hasAccounts := dirExists(accountsDir)
	if !hasCerts && !hasAccounts {
		return nil, fmt.Errorf("import dehydrated: %s does not contain a certs/ or accounts/ directory", root)
	}

	disc := &Discovery{Client: "dehydrated", Root: root}

	configuredDir := ""
	if ca := readDehydratedCA(root); ca != "" {
		if resolved, ok := dehydratedCAs[ca]; ok {
			configuredDir = resolved
		} else if strings.HasPrefix(ca, "https://") || strings.HasPrefix(ca, "http://") {
			configuredDir = NormalizeDirectoryURL(ca)
		}
	}

	if hasAccounts {
		entries, err := os.ReadDir(accountsDir)
		if err != nil {
			return nil, fmt.Errorf("import dehydrated: read accounts directory: %w", err)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 || !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			dir := filepath.Join(accountsDir, e.Name())
			keyPath := filepath.Join(dir, "account_key.pem")
			if !fileExists(keyPath) {
				continue
			}

			directory := decodeDehydratedAccountDir(e.Name())
			if directory == "" {
				directory = configuredDir
			}
			directory = NormalizeDirectoryURL(directory)

			sourceID := e.Name()
			if directory != "" {
				if u, err := url.Parse(directory); err == nil && u.Host != "" {
					sourceID = u.Host + u.Path
				}
			}

			cand := AccountCandidate{SourceID: sourceID}
			keyRaw, err := os.ReadFile(keyPath)
			if err != nil {
				cand.LoadError = fmt.Sprintf("read account_key.pem: %v", err)
				disc.Accounts = append(disc.Accounts, cand)
				continue
			}

			var accountURL, email, status string
			var createdAt time.Time
			if idBytes, err := os.ReadFile(filepath.Join(dir, "account_id.json")); err == nil {
				var idObj dehydratedAccountIDJSON
				if err := json.Unmarshal(idBytes, &idObj); err == nil {
					if idObj.ID != "" {
						accountURL = strings.TrimSpace(idObj.ID)
					} else if idObj.URI != "" {
						accountURL = strings.TrimSpace(idObj.URI)
					}
				}
			}
			if regBytes, err := os.ReadFile(filepath.Join(dir, "registration_info.json")); err == nil {
				var reg dehydratedRegInfoJSON
				if err := json.Unmarshal(regBytes, &reg); err == nil {
					email = firstMailto(reg.Contact)
					status = strings.TrimSpace(reg.Status)
					if reg.CreatedAt != "" {
						if t, err := time.Parse(time.RFC3339, reg.CreatedAt); err == nil {
							createdAt = t
						}
					}
				}
			}
			if fileExists(filepath.Join(dir, "deactivated")) && status == "" {
				status = "deactivated"
			}

			cand.Material = AccountMaterial{
				Source:    sourceID,
				KeyRaw:    keyRaw,
				Directory: directory,
				Email:     email,
				URL:       accountURL,
				Status:    status,
				CreatedAt: createdAt,
			}
			disc.Accounts = append(disc.Accounts, cand)
		}
	}

	if hasCerts {
		entries, err := os.ReadDir(certsDir)
		if err != nil {
			return nil, fmt.Errorf("import dehydrated: read certs directory: %w", err)
		}
		var aliases []string
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			dir := filepath.Join(certsDir, e.Name())
			if !fileExists(filepath.Join(dir, "cert.pem")) || !fileExists(filepath.Join(dir, "privkey.pem")) {
				continue
			}
			aliases = append(aliases, e.Name())
		}
		sort.Strings(aliases)

		for _, alias := range aliases {
			dir := filepath.Join(certsDir, alias)
			cand := CertCandidate{
				SourceID:    alias,
				DefaultName: alias,
			}
			leafPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
			if err != nil {
				cand.LoadError = fmt.Sprintf("read leaf: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}
			keyPEM, err := os.ReadFile(filepath.Join(dir, "privkey.pem"))
			if err != nil {
				cand.LoadError = fmt.Sprintf("read key: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}
			var chainPEM []byte
			chainPath := filepath.Join(dir, "chain.pem")
			if fileExists(chainPath) {
				chainPEM, err = os.ReadFile(chainPath)
				if err != nil {
					cand.LoadError = fmt.Sprintf("read chain: %v", err)
					disc.Certs = append(disc.Certs, cand)
					continue
				}
			}
			cand.Material = CertMaterial{
				Source:     alias,
				Name:       alias,
				CertPEM:    leafPEM,
				ChainPEM:   chainPEM,
				KeyPEM:     keyPEM,
				Directory:  configuredDir,
				IssuerType: "imported",
			}
			disc.Certs = append(disc.Certs, cand)
		}
	}

	return disc, nil
}

// decodeDehydratedAccountDir decodes dehydrated's base64url-encoded CA URL
// folder name (handling the trailing newline added by echo in dehydrated).
func decodeDehydratedAccountDir(name string) string {
	trimmed := strings.TrimRight(name, "=")
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		b, err := enc.DecodeString(trimmed)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(string(b))
		if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
			return s
		}
	}
	return ""
}

func readDehydratedCA(basePath string) string {
	paths := []string{
		filepath.Join(basePath, "config"),
		filepath.Join(basePath, "dehydrated_config"),
	}
	for _, p := range paths {
		ca := readShellVar(p, "CA")
		if ca != "" {
			return ca
		}
	}
	return ""
}

func readShellVar(path, varName string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if key != varName {
			continue
		}
		val := strings.TrimSpace(line[eq+1:])
		val = strings.Trim(val, `"'`)
		return val
	}
	return ""
}
