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

package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"gitfield.org/fsky/gibcert/internal/acmeclient"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/importer"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/storage"
)

type accountOverview struct {
	name      string
	source    string // "configured", "implicit", "orphaned"
	caName    string
	directory string
	proxy     string
	email     string
}

func collectConfiguredAccounts(cfg *config.Config) map[string]accountOverview {
	out := map[string]accountOverview{}
	if cfg == nil {
		return out
	}
	for _, a := range cfg.Accounts {
		out[a.Name] = accountOverview{
			name:      a.Name,
			source:    "configured",
			caName:    a.CA,
			directory: a.Directory,
			proxy:     a.Proxy,
			email:     a.Email,
		}
	}
	for _, cert := range cfg.Certificates {
		if _, local, _ := config.LocalCAForCertificate(cfg, cert); local {
			continue
		}
		issuers, err := config.ACMEIssuersForCertificate(cfg, cert)
		if err != nil {
			continue
		}
		for _, a := range issuers {
			if _, exists := out[a.Name]; exists {
				continue
			}
			out[a.Name] = accountOverview{
				name:      a.Name,
				source:    "implicit",
				caName:    a.CA,
				directory: a.Directory,
				proxy:     a.Proxy,
				email:     a.Email,
			}
		}
	}
	return out
}

func cmdAccountList(p *paths.Paths, args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "usage: gibcert account list")
		return 2
	}
	cfg, cfgErr := loadCfg(p)
	if cfgErr != nil {
		fmt.Fprintf(os.Stderr, "gibcert: config unavailable (%v); showing stored accounts only\n", cfgErr)
	}
	store := newStore(p)

	configured := collectConfiguredAccounts(cfg)
	storedNames, err := store.ListAccountNames()
	if err != nil {
		logError(err)
		return 1
	}

	allNames := make([]string, 0, len(configured)+len(storedNames))
	seen := map[string]bool{}
	for name := range configured {
		allNames = append(allNames, name)
		seen[name] = true
	}
	for _, name := range storedNames {
		if !seen[name] {
			allNames = append(allNames, name)
			seen[name] = true
		}
	}
	sort.Strings(allNames)

	if len(allNames) == 0 {
		fmt.Println("no accounts configured or stored")
		if cfgErr != nil {
			return 1
		}
		return 0
	}

	fmt.Printf("%-24s %-20s %-12s %-28s %s\n", "ACCOUNT", "STATUS", "KEY", "EMAIL", "DIRECTORY")
	for _, name := range allNames {
		ov, isConfigured := configured[name]
		meta, metaErr := store.LoadAccountMeta(name)
		key, keyErr := storage.ReadKey(store.AccountKeyPath(name))

		status := accountRowStatus(ov, isConfigured, meta, metaErr, keyErr)
		keyDesc := "-"
		if keyErr == nil {
			keyDesc = importer.DescribeKey(key.Public())
		}
		email := ov.email
		if email == "" && meta != nil {
			email = meta.Email
		}
		if email == "" {
			email = "-"
		}
		dir := ov.directory
		if dir == "" && meta != nil {
			dir = meta.Directory
		}
		if dir == "" {
			dir = "-"
		}
		fmt.Printf("%-24s %-20s %-12s %-28s %s\n", name, status, keyDesc, email, dir)
	}
	if cfgErr != nil {
		return 1
	}
	return 0
}

func accountRowStatus(ov accountOverview, isConfigured bool, meta *storage.AccountMeta, metaErr, keyErr error) string {
	hasKey := keyErr == nil
	keyMissing := errors.Is(keyErr, os.ErrNotExist)
	metaMissing := errors.Is(metaErr, os.ErrNotExist)

	if !isConfigured {
		switch {
		case !hasKey && !keyMissing:
			return "orphaned (key-error)"
		case metaErr != nil && !metaMissing:
			return "orphaned (meta-error)"
		case hasKey && (meta == nil || meta.URL == ""):
			return "orphaned (no-url)"
		default:
			return "orphaned"
		}
	}

	switch {
	case !hasKey && !keyMissing:
		return "key-error"
	case metaErr != nil && !metaMissing:
		return "meta-error"
	case keyMissing && metaMissing:
		return "unregistered"
	case !hasKey:
		return "key-missing"
	case meta == nil || meta.URL == "":
		return "url-missing"
	case (ov.directory != "" && meta.Directory != ov.directory) || meta.Email != ov.email:
		return "drift"
	default:
		return "ready"
	}
}

func cmdAccountShow(p *paths.Paths, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: gibcert account show <account>")
		return 2
	}
	name := args[0]
	if err := config.ValidateStateName(name); err != nil {
		logError(fmt.Errorf("invalid account name %q: %w", name, err))
		return 2
	}

	cfg, cfgErr := loadOptionalCfg(p)
	if cfgErr != nil {
		fmt.Fprintf(os.Stderr, "gibcert: config unavailable (%v); showing stored state only\n", cfgErr)
	}
	store := newStore(p)

	configured := collectConfiguredAccounts(cfg)
	ov, isConfigured := configured[name]
	// Also allow showing an implicit ca:<name> account even if no cert uses it
	// yet, as long as the CA profile exists in config/builtins.
	if !isConfigured && cfg != nil && strings.HasPrefix(name, "ca:") {
		if acct, err := findACMEAccount(cfg, name); err == nil {
			ov = accountOverview{
				name:      acct.Name,
				source:    "implicit",
				caName:    acct.CA,
				directory: acct.Directory,
				proxy:     acct.Proxy,
			}
			isConfigured = true
		}
	}

	meta, metaErr := store.LoadAccountMeta(name)
	key, keyErr := storage.ReadKey(store.AccountKeyPath(name))
	_, dirStatErr := os.Stat(store.AccountDir(name))
	hasLocal := dirStatErr == nil || !errors.Is(keyErr, os.ErrNotExist) || !errors.Is(metaErr, os.ErrNotExist)
	if !isConfigured && !hasLocal {
		fmt.Fprintf(os.Stderr, "gibcert: account %q not found in config or storage\n", name)
		return 1
	}

	fmt.Printf("account:     %s\n", name)
	if isConfigured {
		if ov.caName != "" {
			fmt.Printf("config:      %s (ca: %s)\n", ov.source, ov.caName)
		} else {
			fmt.Printf("config:      %s\n", ov.source)
		}
	} else if cfgErr != nil {
		fmt.Println("config:      unavailable")
	} else {
		fmt.Println("config:      not in config")
	}
	if cfgErr != nil {
		fmt.Println("status:      unknown")
	} else {
		fmt.Printf("status:      %s\n", accountRowStatus(ov, isConfigured, meta, metaErr, keyErr))
	}

	dir := ov.directory
	if dir == "" && meta != nil {
		dir = meta.Directory
	}
	if dir != "" {
		fmt.Printf("directory:   %s\n", dir)
	}
	if isConfigured && meta != nil && meta.Directory != "" && ov.directory != "" && meta.Directory != ov.directory {
		fmt.Printf("stored dir:  %s\n", meta.Directory)
	}
	if ov.proxy != "" {
		fmt.Printf("proxy:       %s\n", redactProxyURL(ov.proxy))
	}
	email := ov.email
	if email == "" && meta != nil {
		email = meta.Email
	}
	if email != "" {
		fmt.Printf("email:       %s\n", email)
	}
	if isConfigured && meta != nil && meta.Email != ov.email {
		storedEmail := meta.Email
		if storedEmail == "" {
			storedEmail = "(none)"
		}
		fmt.Printf("stored email: %s\n", storedEmail)
	}
	if meta != nil {
		if meta.URL != "" {
			fmt.Printf("url:         %s\n", meta.URL)
		} else {
			fmt.Println("url:         (not recorded)")
		}
		if !meta.CreatedAt.IsZero() {
			fmt.Printf("created at:  %s\n", formatInstant(meta.CreatedAt))
		}
	} else if metaErr != nil && !errors.Is(metaErr, os.ErrNotExist) {
		fmt.Printf("metadata:    error (%v)\n", metaErr)
	}

	if keyErr == nil {
		fmt.Printf("key:         %s\n", importer.DescribeKey(key.Public()))
		if tp, err := acmeclient.AccountThumbprint(key); err == nil {
			fmt.Printf("thumbprint:  %s\n", tp)
		}
	} else if errors.Is(keyErr, os.ErrNotExist) {
		fmt.Println("key:         (not generated)")
	} else {
		fmt.Printf("key:         error (%v)\n", keyErr)
	}

	fmt.Println("canonical:")
	fmt.Printf("  key:       %s\n", store.AccountKeyPath(name))
	fmt.Printf("  meta:      %s\n", store.AccountMetaPath(name))
	nextPath := store.AccountKeyNextPath(name)
	if _, err := os.Stat(nextPath); err == nil {
		fmt.Printf("  next key:  %s (interrupted rotation; settled when the account is next used)\n", nextPath)
	}
	if archives, err := store.ListAccountKeyArchives(name); err == nil && len(archives) > 0 {
		fmt.Println("archives:")
		for _, a := range archives {
			fmt.Printf("  %s\n", a)
		}
	}
	if cfgErr != nil {
		return 1
	}
	return 0
}
