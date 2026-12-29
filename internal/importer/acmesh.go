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
	"path"
	"path/filepath"
	"slices"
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
	globalEmail := firstACMEShEmail(readACMEShVar(filepath.Join(root, "account.conf"), "ACCOUNT_EMAIL"))

	// Discover certificate directories first: their Le_API values are the only
	// place acme.sh records full directory URLs.
	certDirs, err := findACMEShCertDirs(root)
	if err != nil {
		return nil, fmt.Errorf("import acme.sh: %w", err)
	}
	var apis []string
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
			directory = readACMEShVar(confPath, "Le_API")
		}
		if directory != "" && !slices.Contains(apis, directory) {
			apis = append(apis, directory)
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
			// --deactivate-account moves the key to <ca>/deactivated/<id>/ and
			// leaves the "valid" status in account.json.
			caDir, deactivated := rel, false
			if parent := path.Dir(rel); path.Base(parent) == "deactivated" {
				caDir, deactivated = path.Dir(parent), true
			}
			cand := readACMEShAccountDir(dir, rel, caDir, globalEmail, apis, cfg)
			if deactivated {
				cand.Material.Status = "deactivated"
			}
			disc.Accounts = append(disc.Accounts, cand)
		}); err != nil {
			return nil, fmt.Errorf("import acme.sh: read ca directory: %w", err)
		}
	}

	// Very old acme.sh versions kept account.key directly in the root dir.
	if len(disc.Accounts) == 0 && fileExists(filepath.Join(root, "account.key")) {
		cand := readACMEShAccountDir(root, "account", "", globalEmail, apis, cfg)
		if cand.Material.Directory == "" && len(apis) == 1 {
			cand.Material.Directory = apis[0]
		}
		disc.Accounts = append(disc.Accounts, cand)
	}

	return disc, nil
}

// readACMEShAccountDir reads the account stored in dir. caDir is the path of
// its CA below ca/, or "" for the root account.key of very old versions.
func readACMEShAccountDir(dir, sourceID, caDir, globalEmail string, apis []string, cfg *config.Config) AccountCandidate {
	cand := AccountCandidate{SourceID: sourceID}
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
		email = firstACMEShEmail(readACMEShVar(caConfPath, "CA_EMAIL"))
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
	if directory == "" {
		directory = resolveACMEShDirectory(caDir, accountURL, apis, cfg)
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
	return cand
}

// resolveACMEShDirectory finds the directory URL behind caDir. acme.sh names
// that directory <host>/<path> (older versions: <host>) and drops the port, so
// prefer a full URL from apis or a CA profile that maps to the same name, and
// use the account URL to tell servers on different ports apart.
func resolveACMEShDirectory(caDir, accountURL string, apis []string, cfg *config.Config) string {
	acct, err := url.Parse(accountURL)
	if err != nil {
		acct = &url.URL{}
	}
	known := slices.Clone(apis)
	for _, ca := range allKnownCAs(cfg) {
		known = append(known, ca.directory)
	}
	host, caPath, hasPath := strings.Cut(caDir, "/")
	for _, directory := range known {
		u, err := url.Parse(directory)
		if err != nil || u.Host == "" {
			continue
		}
		if caDir == "" {
			if strings.EqualFold(u.Host, acct.Host) {
				return directory
			}
			continue
		}
		if !strings.EqualFold(u.Hostname(), host) || (hasPath && strings.Trim(u.Path, "/") != caPath) {
			continue
		}
		if strings.EqualFold(u.Hostname(), acct.Hostname()) && !strings.EqualFold(u.Host, acct.Host) {
			continue
		}
		return directory
	}
	if !hasPath {
		return ""
	}
	if strings.EqualFold(acct.Hostname(), host) {
		host = acct.Host
	}
	return "https://" + host + "/" + caPath
}

// firstACMEShEmail returns the first address of acme.sh's comma or space
// separated contact list.
func firstACMEShEmail(list string) string {
	fields := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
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
