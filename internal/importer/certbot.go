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
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

type CertbotOptions struct {
	Path     string
	Only     []string
	Name     string
	Accounts bool
	Certs    bool
	DryRun   bool
	Force    bool
	Now      time.Time
}

func ImportCertbot(store *storage.Store, opts CertbotOptions) ([]Result, error) {
	rep, err := ImportClient(context.Background(), store, ClientOptions{
		Client:   "certbot",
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

func looksLikeCertbot(root string) bool {
	if dirExists(filepath.Join(root, "live")) {
		return true
	}
	accountsDir := filepath.Join(root, "accounts")
	if !dirExists(accountsDir) {
		return false
	}
	if dirExists(filepath.Join(root, "renewal")) {
		return true
	}
	found := false
	_ = walkAccountDirsBounded(accountsDir, "private_key.json", 8, func(_, _ string) {
		found = true
	})
	return found
}

type certbotRenewalParams struct {
	server  string
	account string
}

type certbotRegrJSON struct {
	URI  string `json:"uri"`
	Body struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
	} `json:"body"`
}

type certbotMetaJSON struct {
	CreationDT string `json:"creation_dt"`
}

func discoverCertbot(root string, _ *config.Config) (*Discovery, error) {
	liveDir := filepath.Join(root, "live")
	accountsDir := filepath.Join(root, "accounts")
	hasLive := dirExists(liveDir)
	hasAccounts := dirExists(accountsDir)
	if !hasLive && !hasAccounts {
		return nil, fmt.Errorf("import certbot: %s does not contain a live/ or accounts/ directory", root)
	}

	disc := &Discovery{Client: "certbot", Root: root}

	// Read all renewal/*.conf files up front so accounts can recover exact
	// server URLs (including non-HTTPS or custom-port directories) and certs
	// can link to their account ID.
	renewals := map[string]certbotRenewalParams{}
	accountServerByID := map[string]string{}
	renewalDir := filepath.Join(root, "renewal")
	if entries, err := os.ReadDir(renewalDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			certName := strings.TrimSuffix(e.Name(), ".conf")
			params, err := readCertbotRenewalParams(filepath.Join(renewalDir, e.Name()))
			if err != nil {
				continue
			}
			renewals[certName] = params
			if params.account != "" && params.server != "" && accountServerByID[params.account] == "" {
				accountServerByID[params.account] = params.server
			}
		}
	}

	if hasAccounts {
		type rawAcct struct {
			dir     string
			rel     string
			acctID  string
			srvPath string
		}
		var found []rawAcct
		if err := walkAccountDirsBounded(accountsDir, "private_key.json", 8, func(dir, rel string) {
			srvPath, acctID := path.Split(rel)
			srvPath = strings.TrimSuffix(srvPath, "/")
			found = append(found, rawAcct{
				dir:     dir,
				rel:     rel,
				acctID:  acctID,
				srvPath: srvPath,
			})
		}); err != nil {
			return nil, fmt.Errorf("import certbot: read accounts directory: %w", err)
		}

		idCounts := map[string]int{}
		for _, a := range found {
			idCounts[a.acctID]++
		}
		for _, a := range found {
			sourceID := a.acctID
			if idCounts[a.acctID] > 1 || sourceID == "" {
				sourceID = a.rel
			}
			cand := AccountCandidate{SourceID: sourceID}
			keyRaw, err := os.ReadFile(filepath.Join(a.dir, "private_key.json"))
			if err != nil {
				cand.LoadError = fmt.Sprintf("read private_key.json: %v", err)
				disc.Accounts = append(disc.Accounts, cand)
				continue
			}

			var accountURL, email, status string
			if regrBytes, err := os.ReadFile(filepath.Join(a.dir, "regr.json")); err == nil {
				var regr certbotRegrJSON
				if err := json.Unmarshal(regrBytes, &regr); err == nil {
					accountURL = strings.TrimSpace(regr.URI)
					email = firstMailto(regr.Body.Contact)
					status = strings.TrimSpace(regr.Body.Status)
				}
			}

			var createdAt time.Time
			if metaBytes, err := os.ReadFile(filepath.Join(a.dir, "meta.json")); err == nil {
				var meta certbotMetaJSON
				if err := json.Unmarshal(metaBytes, &meta); err == nil && meta.CreationDT != "" {
					if t, err := time.Parse(time.RFC3339, meta.CreationDT); err == nil {
						createdAt = t
					}
				}
			}

			directory := accountServerByID[a.acctID]
			if directory == "" && a.srvPath != "" {
				directory = "https://" + a.srvPath
			}
			directory = NormalizeDirectoryURL(directory)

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

	if hasLive {
		entries, err := os.ReadDir(liveDir)
		if err != nil {
			return nil, fmt.Errorf("import certbot: read live directory: %w", err)
		}
		var names []string
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, ".") || name == "README" {
				continue
			}
			dir := filepath.Join(liveDir, name)
			if !fileExists(filepath.Join(dir, "cert.pem")) || !fileExists(filepath.Join(dir, "privkey.pem")) {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)

		for _, name := range names {
			dir := filepath.Join(liveDir, name)
			params := renewals[name]
			cand := CertCandidate{
				SourceID:        name,
				DefaultName:     name,
				AccountSourceID: params.account,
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
				Source:     name,
				Name:       name,
				CertPEM:    leafPEM,
				ChainPEM:   chainPEM,
				KeyPEM:     keyPEM,
				Directory:  NormalizeDirectoryURL(params.server),
				IssuerType: "imported",
			}
			disc.Certs = append(disc.Certs, cand)
		}
	}

	return disc, nil
}

func readCertbotRenewalParams(path string) (certbotRenewalParams, error) {
	f, err := os.Open(path)
	if err != nil {
		return certbotRenewalParams{}, err
	}
	defer f.Close()

	var params certbotRenewalParams
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	inRenewalParams := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[renewalparams]" {
			inRenewalParams = true
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inRenewalParams = false
			continue
		}
		if !inRenewalParams {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.Trim(strings.TrimSpace(line[eq+1:]), `"'`)
		switch key {
		case "server":
			params.server = val
		case "account":
			params.account = val
		}
	}
	return params, scanner.Err()
}
