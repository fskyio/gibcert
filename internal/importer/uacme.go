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
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gitfield.org/fsky/gibcert/internal/config"
)

func looksLikeUacme(root string) bool {
	if fileExists(filepath.Join(root, "private", "key.pem")) {
		return true
	}
	certs, err := findUacmeCertDirs(root)
	return err == nil && len(certs) > 0
}

func discoverUacme(root string, _ *config.Config) (*Discovery, error) {
	privateDir := filepath.Join(root, "private")
	certNames, err := findUacmeCertDirs(root)
	if err != nil {
		return nil, fmt.Errorf("import uacme: %w", err)
	}
	acctKeyPath := filepath.Join(privateDir, "key.pem")
	hasAccount := fileExists(acctKeyPath)
	if !hasAccount && len(certNames) == 0 && !dirExists(privateDir) {
		return nil, fmt.Errorf("import uacme: %s does not look like a uacme configuration directory", root)
	}

	disc := &Discovery{Client: "uacme", Root: root}

	if hasAccount {
		cand := AccountCandidate{
			SourceID:    "uacme",
			DefaultName: "uacme",
		}
		keyRaw, err := os.ReadFile(acctKeyPath)
		if err != nil {
			cand.LoadError = fmt.Sprintf("read private/key.pem: %v", err)
		} else {
			cand.Material = AccountMaterial{
				Source: "uacme",
				KeyRaw: keyRaw,
			}
		}
		disc.Accounts = append(disc.Accounts, cand)
	}

	for _, name := range certNames {
		cand := CertCandidate{
			SourceID:    name,
			DefaultName: name,
		}
		if hasAccount {
			cand.AccountSourceID = "uacme"
		}
		crtPEM, err := os.ReadFile(filepath.Join(root, name, "cert.pem"))
		if err != nil {
			cand.LoadError = fmt.Sprintf("read cert: %v", err)
			disc.Certs = append(disc.Certs, cand)
			continue
		}
		keyPEM, err := os.ReadFile(filepath.Join(privateDir, name, "key.pem"))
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
		cand.Material = CertMaterial{
			Source:     name,
			Name:       name,
			CertPEM:    leafPEM,
			ChainPEM:   chainPEM,
			KeyPEM:     keyPEM,
			IssuerType: "imported",
		}
		disc.Certs = append(disc.Certs, cand)
	}

	return disc, nil
}

func findUacmeCertDirs(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	privateDir := filepath.Join(root, "private")
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == "private" {
			continue
		}
		if fileExists(filepath.Join(root, name, "cert.pem")) &&
			fileExists(filepath.Join(privateDir, name, "key.pem")) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}
