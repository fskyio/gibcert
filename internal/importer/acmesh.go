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

// Package importer reads existing certificate and ACME account material from
// other ACME clients and writes it into gibcert's canonical storage.
package importer

import (
	"bufio"
	"context"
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

// ACMEShOptions controls a single acme.sh import run.
type ACMEShOptions struct {
	Path     string
	Only     []string
	Name     string
	Accounts bool
	Certs    bool
	DryRun   bool
	Force    bool
	Now      time.Time
}

// ImportACMESh walks an acme.sh state directory and imports discovered accounts
// and certificates into store.
func ImportACMESh(store *storage.Store, opts ACMEShOptions) ([]Result, error) {
	rep, err := ImportClient(context.Background(), store, ClientOptions{
		Client:   "acme.sh",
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

func looksLikeACMESh(root string) bool {
	if dirExists(filepath.Join(root, "ca")) || fileExists(filepath.Join(root, "account.conf")) {
		return true
	}
	candidates, err := findACMEShCertDirs(root)
	return err == nil && len(candidates) > 0
}

type acmeshCertDir struct {
	dir     string
	dirName string
	ecc     bool
}

type acmeshAccountJSON struct {
	Status    string   `json:"status"`
	Contact   []string `json:"contact"`
	CreatedAt string   `json:"createdAt"`
}

func discoverACMESh(root string, cfg *config.Config) (*Discovery, error) {
	disc := &Discovery{Client: "acme.sh", Root: root}

	// Read global account email fallback from account.conf if present.
	globalEmail := readACMEShVar(filepath.Join(root, "account.conf"), "ACCOUNT_EMAIL")

	// Discover certificate directories first so we can map CA hosts to exact
	// Le_API directory URLs for older single-level ca/<host>/ directories.
	certDirs, err := findACMEShCertDirs(root)
	if err != nil {
		return nil, fmt.Errorf("import acme.sh: %w", err)
	}
	apiByHost := map[string]string{}
	for _, c := range certDirs {
		name := acmeshTargetName(c)
		base := strings.TrimSuffix(c.dirName, "_ecc")
		cand := CertCandidate{
			SourceID:    c.dirName,
			DefaultName: name,
		}
		leafPEM, err := os.ReadFile(filepath.Join(c.dir, base+".cer"))
		if err != nil {
			cand.LoadError = fmt.Sprintf("read leaf: %v", err)
			disc.Certs = append(disc.Certs, cand)
			continue
		}
		keyPEM, err := os.ReadFile(filepath.Join(c.dir, base+".key"))
		if err != nil {
			cand.LoadError = fmt.Sprintf("read key: %v", err)
			disc.Certs = append(disc.Certs, cand)
			continue
		}
		var chainPEM []byte
		chainPath := filepath.Join(c.dir, "ca.cer")
		if fileExists(chainPath) {
			chainPEM, err = os.ReadFile(chainPath)
			if err != nil {
				cand.LoadError = fmt.Sprintf("read chain: %v", err)
				disc.Certs = append(disc.Certs, cand)
				continue
			}
		}
		directory := ""
		confPath := filepath.Join(c.dir, base+".conf")
		if fileExists(confPath) {
			directory = NormalizeDirectoryURL(readACMEShVar(confPath, "Le_API"))
		}
		if directory != "" {
			if u, err := url.Parse(directory); err == nil && u.Host != "" {
				host := strings.ToLower(u.Host)
				if apiByHost[host] == "" {
					apiByHost[host] = directory
				}
			}
		}
		cand.Material = CertMaterial{
			Source:     c.dirName,
			Name:       name,
			CertPEM:    leafPEM,
			ChainPEM:   chainPEM,
			KeyPEM:     keyPEM,
			Directory:  directory,
			IssuerType: "imported",
		}
		disc.Certs = append(disc.Certs, cand)
	}

	caRoot := filepath.Join(root, "ca")
	if dirExists(caRoot) {
		if err := walkAccountDirsBounded(caRoot, "account.key", 8, func(dir, rel string) {
			cand := readACMEShAccountDir(dir, rel, globalEmail, apiByHost, cfg)
			disc.Accounts = append(disc.Accounts, cand)
		}); err != nil {
			return nil, fmt.Errorf("import acme.sh: read ca directory: %w", err)
		}
	}

	// Very old acme.sh versions kept account.key directly in the root dir.
	if len(disc.Accounts) == 0 && fileExists(filepath.Join(root, "account.key")) {
		cand := readACMEShAccountDir(root, "account", globalEmail, apiByHost, cfg)
		if cand.Material.Directory == "" {
			if len(apiByHost) == 1 {
				for _, d := range apiByHost {
					cand.Material.Directory = d
				}
			}
		}
		disc.Accounts = append(disc.Accounts, cand)
	}

	return disc, nil
}

func readACMEShAccountDir(dir, rel, globalEmail string, apiByHost map[string]string, cfg *config.Config) AccountCandidate {
	cand := AccountCandidate{SourceID: rel}
	keyRaw, err := os.ReadFile(filepath.Join(dir, "account.key"))
	if err != nil {
		cand.LoadError = fmt.Sprintf("read account.key: %v", err)
		return cand
	}

	caConfPath := filepath.Join(dir, "ca.conf")
	accountURL := strings.TrimSpace(readACMEShVar(caConfPath, "ACCOUNT_URL"))

	var email, status string
	var createdAt time.Time
	if rawJSON, err := os.ReadFile(filepath.Join(dir, "account.json")); err == nil {
		var aj acmeshAccountJSON
		if err := json.Unmarshal(rawJSON, &aj); err == nil {
			email = firstMailto(aj.Contact)
			status = strings.TrimSpace(aj.Status)
			if aj.CreatedAt != "" {
				if t, err := time.Parse(time.RFC3339, aj.CreatedAt); err == nil {
					createdAt = t
				}
			}
		}
	}
	if email == "" {
		email = globalEmail
	}

	directory := ""
	if rawDir, err := os.ReadFile(filepath.Join(dir, "directory")); err == nil {
		line := strings.TrimSpace(string(rawDir))
		if strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "http://") {
			directory = line
		}
	}
	if directory == "" && rel != "" && rel != "account" {
		if strings.Contains(rel, "/") {
			directory = "https://" + rel
		} else {
			host := strings.ToLower(rel)
			if d := apiByHost[host]; d != "" {
				directory = d
			} else if d := DirectoryForHost(host, cfg); d != "" {
				directory = d
			}
		}
	}
	if directory == "" && accountURL != "" {
		if u, err := url.Parse(accountURL); err == nil && u.Host != "" {
			host := strings.ToLower(u.Host)
			if d := apiByHost[host]; d != "" {
				directory = d
			} else if d := DirectoryForHost(host, cfg); d != "" {
				directory = d
			}
		}
	}
	directory = NormalizeDirectoryURL(directory)

	cand.Material = AccountMaterial{
		Source:    rel,
		KeyRaw:    keyRaw,
		Directory: directory,
		Email:     email,
		URL:       accountURL,
		Status:    status,
		CreatedAt: createdAt,
	}
	return cand
}

func findACMEShCertDirs(root string) ([]acmeshCertDir, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []acmeshCertDir
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == "ca" || name == "http.header" {
			continue
		}
		dir := filepath.Join(root, name)
		base := strings.TrimSuffix(name, "_ecc")
		certPath := filepath.Join(dir, base+".cer")
		keyPath := filepath.Join(dir, base+".key")
		if !fileExists(certPath) || !fileExists(keyPath) {
			continue
		}
		out = append(out, acmeshCertDir{
			dir:     dir,
			dirName: name,
			ecc:     strings.HasSuffix(name, "_ecc"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].dirName < out[j].dirName })
	return out, nil
}

func acmeshTargetName(c acmeshCertDir) string {
	if c.ecc {
		return strings.TrimSuffix(c.dirName, "_ecc") + "-ecc"
	}
	return c.dirName
}

// readACMEShVar extracts a shell variable assignment like VAR='value' from an
// acme.sh conf file. Returns "" if missing or unreadable.
func readACMEShVar(path, varName string) string {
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
		if strings.TrimSpace(line[:eq]) != varName {
			continue
		}
		val := strings.TrimSpace(line[eq+1:])
		val = strings.TrimPrefix(val, "'")
		val = strings.TrimSuffix(val, "'")
		val = strings.TrimPrefix(val, `"`)
		val = strings.TrimSuffix(val, `"`)
		return val
	}
	return ""
}
