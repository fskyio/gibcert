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
	"context"
	"crypto"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/acmeclient"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/importer"
	"gitfield.org/fsky/gibcert/internal/lock"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/storage"
)

const importSupportedSources = "auto, acme.sh, caddy, certbot, dehydrated, lego, uacme, account, cert, pem"

type keyValueMap map[string]string

func (m *keyValueMap) String() string {
	if *m == nil {
		return ""
	}
	parts := make([]string, 0, len(*m))
	for k, v := range *m {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ",")
}

func (m *keyValueMap) Set(v string) error {
	src, dst, ok := strings.Cut(v, "=")
	src = strings.TrimSpace(src)
	dst = strings.TrimSpace(dst)
	if !ok || src == "" || dst == "" {
		return fmt.Errorf("expected SRC=DST, got %q", v)
	}
	if *m == nil {
		*m = map[string]string{}
	}
	if _, dup := (*m)[src]; dup {
		return fmt.Errorf("duplicate --map source %q", src)
	}
	(*m)[src] = dst
	return nil
}

func cmdImport(p *paths.Paths, args []string) int {
	if len(args) == 0 {
		printImportUsage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "auto":
		return cmdImportClient(p, "", args[1:])
	case "acme.sh", "caddy", "certbot", "dehydrated", "lego", "uacme":
		return cmdImportClient(p, args[0], args[1:])
	case "account":
		return cmdImportAccount(p, args[1:])
	case "cert", "pem":
		return cmdImportPEM(p, args[0], args[1:])
	}

	// Auto-detect mode when flags precede <path>, e.g. `gibcert import --dry-run /etc/letsencrypt`.
	if strings.HasPrefix(args[0], "-") {
		return cmdImportClient(p, "", args)
	}

	// Auto-detect mode when a single directory path is given directly:
	// `gibcert import /etc/letsencrypt`.
	if len(args) == 1 {
		info, err := os.Stat(args[0])
		if err == nil {
			if !info.IsDir() {
				fmt.Fprintf(os.Stderr, "gibcert: %s is a file, not a directory (use `gibcert import account` or `gibcert import pem` for individual files)\n", args[0])
				return 2
			}
			return cmdImportClient(p, "", args)
		}
		if looksLikeFilesystemPath(args[0]) {
			logError(fmt.Errorf("import: %w", err))
			return 1
		}
	}
	if len(args) > 1 && looksLikeFilesystemPath(args[0]) {
		fmt.Fprintf(os.Stderr, "gibcert: flags must appear before <path> (for example: gibcert import --dry-run %s)\n", args[0])
		return 2
	}

	fmt.Fprintf(os.Stderr, "gibcert: unknown import source %q (supported: %s)\n", args[0], importSupportedSources)
	return 2
}

func looksLikeFilesystemPath(arg string) bool {
	return arg == "." || arg == ".." ||
		strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
		strings.ContainsAny(arg, `/\`)
}

func printImportUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: gibcert import [flags] <path>                    (auto-detect client)")
	fmt.Fprintln(w, "       gibcert import <client> [flags] <path>           (acme.sh, caddy, certbot, dehydrated, lego, uacme)")
	fmt.Fprintln(w, "       gibcert import account [flags] --name NAME --key FILE [--ca CA | --directory URL] [--email EMAIL] [--url URI]")
	fmt.Fprintln(w, "       gibcert import pem|cert [flags] --name NAME --key KEY (--cert CERT [--chain CHAIN] | --fullchain FULLCHAIN)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "client flags:")
	fmt.Fprintln(w, "  --accounts          import only ACME accounts (default: both accounts and certificates)")
	fmt.Fprintln(w, "  --certs             import only certificates")
	fmt.Fprintln(w, "  --only ID           import only this item (repeatable; e.g. cert/example.com or account/letsencrypt)")
	fmt.Fprintln(w, "  --except ID         skip this item (repeatable)")
	fmt.Fprintln(w, "  --map SRC=DST       rename a discovered account or certificate (repeatable)")
	fmt.Fprintln(w, "  --name NAME         store a single selected account or certificate under NAME")
	fmt.Fprintln(w, "  --ca NAME           fallback ACME CA profile when source records no directory URL")
	fmt.Fprintln(w, "  --directory URL     fallback ACME directory URL (mutually exclusive with --ca)")
	fmt.Fprintln(w, "  --verify            verify accounts at their CA (onlyReturnExisting) and recover missing URLs")
	fmt.Fprintln(w, "  --proxy URL         proxy URL for --verify (overrides configured CA/account proxy)")
	fmt.Fprintln(w, "  --print-config      print starter gibcert.scfg blocks to stdout (status goes to stderr)")
	fmt.Fprintln(w, "  --dry-run           print what would be imported without writing state")
	fmt.Fprintln(w, "  --force             overwrite existing canonical state (archives prior key)")
}

func cmdImportClient(p *paths.Paths, client string, args []string) int {
	fsName := "import"
	if client != "" {
		fsName = "import " + client
	}
	fs := flag.NewFlagSet(fsName, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { printImportUsage(os.Stderr) }

	var (
		accounts    bool
		certs       bool
		dryRun      bool
		force       bool
		verify      bool
		printConfig bool
		name        string
		caName      string
		directory   string
		proxyURL    string
		only        stringList
		except      stringList
		mapping     keyValueMap
	)
	fs.BoolVar(&accounts, "accounts", false, "import only ACME accounts")
	fs.BoolVar(&certs, "certs", false, "import only certificates")
	fs.BoolVar(&dryRun, "dry-run", false, "print what would be imported without writing")
	fs.BoolVar(&force, "force", false, "overwrite existing canonical state")
	fs.BoolVar(&verify, "verify", false, "verify accounts at their CA and recover missing URLs")
	fs.BoolVar(&printConfig, "print-config", false, "print starter gibcert.scfg blocks to stdout")
	fs.StringVar(&name, "name", "", "store a single selected item under this name")
	fs.StringVar(&caName, "ca", "", "fallback ACME CA profile when source records no directory")
	fs.StringVar(&directory, "directory", "", "fallback ACME directory URL")
	fs.StringVar(&proxyURL, "proxy", "", "proxy URL for --verify")
	fs.Var(&only, "only", "import only this item (repeatable)")
	fs.Var(&except, "except", "skip this item (repeatable)")
	fs.Var(&mapping, "map", "rename a discovered item as SRC=DST (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		printImportUsage(os.Stderr)
		return 2
	}
	path := fs.Arg(0)

	// When auto-detecting from `gibcert import --flags foo`, distinguish a
	// nonexistent bare word from a filesystem path.
	if client == "" {
		if info, err := os.Stat(path); err != nil {
			if !looksLikeFilesystemPath(path) {
				fmt.Fprintf(os.Stderr, "gibcert: unknown import source or missing path %q (supported: %s)\n", path, importSupportedSources)
				return 2
			}
			logError(fmt.Errorf("import: %w", err))
			return 1
		} else if !info.IsDir() {
			fmt.Fprintf(os.Stderr, "gibcert: %s is a file, not a directory (use `gibcert import account` or `gibcert import pem` for individual files)\n", path)
			return 2
		}
	}

	cfg, err := loadOptionalCfg(p)
	if err != nil {
		logError(fmt.Errorf("import: %w", err))
		return 1
	}
	resolvedDir, err := resolveImportDirectory(cfg, caName, directory)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gibcert: %v\n", err)
		return 2
	}
	if proxyURL != "" && !verify {
		fmt.Fprintln(os.Stderr, "gibcert: --proxy requires --verify")
		return 2
	}

	var verifyFn importer.AccountVerifyFunc
	if verify {
		verifyFn = makeAccountVerifier(cfg, proxyURL)
	}

	return runImportReport(p, dryRun, printConfig, func(store *storage.Store) (*importer.ImportReport, error) {
		return importer.ImportClient(context.Background(), store, importer.ClientOptions{
			Client:    client,
			Path:      path,
			Accounts:  accounts,
			Certs:     certs,
			Only:      only,
			Except:    except,
			Map:       mapping,
			Name:      name,
			Directory: resolvedDir,
			DryRun:    dryRun,
			Force:     force,
			Now:       time.Now(),
			Config:    cfg,
			Verify:    verifyFn,
		})
	})
}

func cmdImportAccount(p *paths.Paths, args []string) int {
	fs := flag.NewFlagSet("import account", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { printImportUsage(os.Stderr) }

	var (
		dryRun      bool
		force       bool
		verify      bool
		printConfig bool
		name        string
		keyPath     string
		caName      string
		directory   string
		email       string
		accountURL  string
		proxyURL    string
	)
	fs.BoolVar(&dryRun, "dry-run", false, "print what would be imported without writing")
	fs.BoolVar(&force, "force", false, "overwrite existing canonical state")
	fs.BoolVar(&verify, "verify", false, "verify account at the CA and recover missing URL/email")
	fs.BoolVar(&printConfig, "print-config", false, "print starter gibcert.scfg block to stdout")
	fs.StringVar(&name, "name", "", "store imported account under this name")
	fs.StringVar(&keyPath, "key", "", "path to account private key (PEM or Certbot JWK JSON)")
	fs.StringVar(&caName, "ca", "", "ACME CA profile name")
	fs.StringVar(&directory, "directory", "", "ACME directory URL")
	fs.StringVar(&email, "email", "", "ACME account contact email")
	fs.StringVar(&accountURL, "url", "", "ACME account registration URL")
	fs.StringVar(&proxyURL, "proxy", "", "proxy URL for --verify")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		printImportUsage(os.Stderr)
		return 2
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "gibcert: import account requires --name")
		return 2
	}
	if keyPath == "" {
		fmt.Fprintln(os.Stderr, "gibcert: import account requires --key")
		return 2
	}
	if proxyURL != "" && !verify {
		fmt.Fprintln(os.Stderr, "gibcert: --proxy requires --verify")
		return 2
	}

	cfg, err := loadOptionalCfg(p)
	if err != nil {
		logError(fmt.Errorf("import: %w", err))
		return 1
	}
	resolvedDir, err := resolveImportDirectory(cfg, caName, directory)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gibcert: %v\n", err)
		return 2
	}
	// If neither --ca nor --directory was provided, inherit from a matching
	// account in the loaded config (explicit or implicit ca:<name>).
	if resolvedDir == "" && cfg != nil {
		if acct, err := findACMEAccount(cfg, name); err == nil {
			resolvedDir = acct.Directory
			if email == "" && acct.Email != "" {
				email = acct.Email
			}
		}
	}

	var verifyFn importer.AccountVerifyFunc
	if verify {
		verifyFn = makeAccountVerifier(cfg, proxyURL)
	}

	return runImportReport(p, dryRun, printConfig, func(store *storage.Store) (*importer.ImportReport, error) {
		return importer.ImportAccountFileWithReport(context.Background(), store, importer.AccountFileOptions{
			Name:      name,
			KeyPath:   keyPath,
			Directory: resolvedDir,
			Email:     email,
			URL:       accountURL,
			DryRun:    dryRun,
			Force:     force,
			Now:       time.Now(),
			Verify:    verifyFn,
		}, cfg)
	})
}

func cmdImportPEM(p *paths.Paths, subcmd string, args []string) int {
	fs := flag.NewFlagSet("import "+subcmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { printImportUsage(os.Stderr) }

	var (
		dryRun        bool
		force         bool
		printConfig   bool
		name          string
		certPath      string
		chainPath     string
		fullchainPath string
		keyPath       string
		account       string
		caName        string
		directory     string
	)
	fs.BoolVar(&dryRun, "dry-run", false, "print what would be imported without writing")
	fs.BoolVar(&force, "force", false, "overwrite existing canonical state")
	fs.BoolVar(&printConfig, "print-config", false, "print starter gibcert.scfg block to stdout")
	fs.StringVar(&name, "name", "", "store imported certificate under this name")
	fs.StringVar(&certPath, "cert", "", "path to leaf certificate PEM")
	fs.StringVar(&chainPath, "chain", "", "path to chain certificate PEM")
	fs.StringVar(&fullchainPath, "fullchain", "", "path to fullchain PEM")
	fs.StringVar(&keyPath, "key", "", "path to private key PEM")
	fs.StringVar(&account, "account", "", "associate certificate metadata with this gibcert account name")
	fs.StringVar(&caName, "ca", "", "ACME CA profile name to record in metadata")
	fs.StringVar(&directory, "directory", "", "ACME directory URL to record in metadata")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		printImportUsage(os.Stderr)
		return 2
	}
	if name == "" {
		fmt.Fprintf(os.Stderr, "gibcert: import %s requires --name\n", subcmd)
		return 2
	}
	if keyPath == "" {
		fmt.Fprintf(os.Stderr, "gibcert: import %s requires --key\n", subcmd)
		return 2
	}
	hasCert := certPath != ""
	hasFullchain := fullchainPath != ""
	if hasCert == hasFullchain {
		fmt.Fprintf(os.Stderr, "gibcert: import %s requires exactly one of --cert or --fullchain\n", subcmd)
		return 2
	}
	if hasFullchain && chainPath != "" {
		fmt.Fprintf(os.Stderr, "gibcert: import %s cannot use --chain with --fullchain\n", subcmd)
		return 2
	}

	cfg, err := loadOptionalCfg(p)
	if err != nil {
		logError(fmt.Errorf("import: %w", err))
		return 1
	}
	resolvedDir, err := resolveImportDirectory(cfg, caName, directory)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gibcert: %v\n", err)
		return 2
	}

	return runImportReport(p, dryRun, printConfig, func(store *storage.Store) (*importer.ImportReport, error) {
		return importer.ImportPEMWithReport(store, importer.PEMOptions{
			Name:          name,
			CertPath:      certPath,
			ChainPath:     chainPath,
			FullchainPath: fullchainPath,
			KeyPath:       keyPath,
			Account:       account,
			Directory:     resolvedDir,
			DryRun:        dryRun,
			Force:         force,
			Now:           time.Now(),
		}, cfg)
	})
}

// loadOptionalCfg is loadCfg for commands that also work without a config, such
// as an import that precedes writing one. Only a missing file yields a nil
// config; a broken one is an error, because account names and proxies come from
// it.
func loadOptionalCfg(p *paths.Paths) (*config.Config, error) {
	if p == nil || p.Config == "" {
		return nil, nil
	}
	if _, err := os.Stat(p.Config); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return loadCfg(p)
}

func resolveImportDirectory(cfg *config.Config, caName, directory string) (string, error) {
	if caName != "" && directory != "" {
		return "", errors.New("--ca and --directory are mutually exclusive")
	}
	if directory != "" {
		return importer.CanonicalDirectoryURL(directory, cfg), nil
	}
	if caName == "" {
		return "", nil
	}
	var userCAs []*config.CA
	if cfg != nil {
		userCAs = cfg.CAs
	}
	ca, ok := config.CAProfiles(userCAs)[caName]
	if !ok {
		return "", fmt.Errorf("unknown ca %q", caName)
	}
	if ca.Type != "acme" {
		return "", fmt.Errorf("ca %q is %s, want acme", caName, ca.Type)
	}
	return ca.Directory, nil
}

func makeAccountVerifier(cfg *config.Config, proxyOverride string) importer.AccountVerifyFunc {
	return func(ctx context.Context, accountName, directory string, key crypto.Signer) (*importer.VerifiedAccount, error) {
		proxy := proxyOverride
		if proxy == "" {
			proxy = proxyForAccount(cfg, accountName, directory)
		}
		httpClient, err := acmeHTTPClient(proxy)
		if err != nil {
			return nil, err
		}
		timeout := 30 * time.Second
		if proxy != "" {
			timeout = 90 * time.Second
		}
		vctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res, err := acmeclient.LookupAccount(vctx, directory, key, httpClient)
		if err != nil {
			return nil, err
		}
		return &importer.VerifiedAccount{
			URL:    res.URL,
			Status: res.Status,
			Email:  res.Email,
		}, nil
	}
}

func runImportReport(p *paths.Paths, dryRun, printConfig bool, fn func(*storage.Store) (*importer.ImportReport, error)) int {
	store := newStore(p)
	if !dryRun {
		if err := store.Init(); err != nil {
			logError(err)
			return 1
		}
		lk, err := lock.Acquire(store.LockPath(), 5*time.Second)
		if err != nil {
			logError(err)
			return 1
		}
		defer lk.Release()
	}

	report, err := fn(store)
	if err != nil {
		logError(err)
		return 1
	}

	statusOut := io.Writer(os.Stdout)
	if printConfig {
		// Keep stdout clean scfg when --print-config is requested so operators
		// can redirect `> imported.scfg`.
		statusOut = os.Stderr
	}

	if report.Detected {
		fmt.Fprintf(statusOut, "detected client: %s\n", report.Client)
	}

	if len(report.Results) == 0 {
		fmt.Fprintln(statusOut, "nothing found to import")
		return 0
	}

	var accountResults, certResults []importer.Result
	for _, r := range report.Results {
		if r.Kind == importer.KindAccount {
			accountResults = append(accountResults, r)
		} else {
			certResults = append(certResults, r)
		}
	}

	printGroup := func(heading string, items []importer.Result) {
		if len(items) == 0 {
			return
		}
		if heading != "" {
			fmt.Fprintln(statusOut, heading)
		}
		for _, r := range items {
			label := formatImportLabel(r)
			fmt.Fprintf(statusOut, "  %s: %s", label, r.Status)
			if r.Detail != "" {
				fmt.Fprintf(statusOut, " (%s)", r.Detail)
			}
			fmt.Fprintln(statusOut)
		}
	}

	both := len(accountResults) > 0 && len(certResults) > 0
	if both {
		printGroup("accounts:", accountResults)
		printGroup("certificates:", certResults)
	} else {
		printGroup("", accountResults)
		printGroup("", certResults)
	}

	acctImported, acctPlanned, certImported, certPlanned, skipped, failed := 0, 0, 0, 0, 0, 0
	for _, r := range report.Results {
		switch r.Status {
		case importer.StatusImported:
			if r.Kind == importer.KindAccount {
				acctImported++
			} else {
				certImported++
			}
		case importer.StatusPlanned:
			if r.Kind == importer.KindAccount {
				acctPlanned++
			} else {
				certPlanned++
			}
		case importer.StatusSkipped:
			skipped++
		case importer.StatusFailed:
			failed++
		}
	}

	if dryRun {
		fmt.Fprintf(statusOut, "dry-run: %s planned, %d skipped, %d failed\n",
			formatImportCounts(acctPlanned, certPlanned), skipped, failed)
	} else {
		fmt.Fprintf(statusOut, "imported %s, skipped %d, failed %d\n",
			formatImportCounts(acctImported, certImported), skipped, failed)
		if !printConfig && (acctImported > 0 || certImported > 0) {
			fmt.Fprintln(statusOut, "next: add matching `account`/`certificate` blocks to your config (rerun with --print-config for a starter snippet), then run `gibcert check` and `gibcert plan`")
		}
	}

	if printConfig && report.ConfigSnippet != "" {
		fmt.Fprint(os.Stdout, report.ConfigSnippet)
	}

	if failed > 0 {
		return 1
	}
	return 0
}

func formatImportLabel(r importer.Result) string {
	prefix := ""
	if r.Kind != "" {
		prefix = r.Kind + "/"
	}
	label := prefix + r.Source
	if r.Name != "" && r.Name != r.Source {
		label = fmt.Sprintf("%s%s -> %s", prefix, r.Source, r.Name)
	}
	if r.NameReason != "" {
		label += " [" + r.NameReason + "]"
	}
	return label
}

func formatImportCounts(accounts, certs int) string {
	switch {
	case accounts > 0 && certs > 0:
		return fmt.Sprintf("%d %s, %d %s", accounts, pluralize(accounts, "account", "accounts"), certs, pluralize(certs, "certificate", "certificates"))
	case accounts > 0:
		return fmt.Sprintf("%d %s", accounts, pluralize(accounts, "account", "accounts"))
	case certs > 0:
		return fmt.Sprintf("%d %s", certs, pluralize(certs, "certificate", "certificates"))
	default:
		return "0"
	}
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
