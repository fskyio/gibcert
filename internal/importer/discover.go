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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// SupportedClients lists every ACME client layout supported by ImportClient
// and DetectClient, in sorted order.
var SupportedClients = []string{"acme.sh", "caddy", "certbot", "dehydrated", "lego", "uacme"}

// Discovery holds the raw accounts and certificates found inside a foreign
// ACME client state directory.
type Discovery struct {
	Client   string
	Root     string
	Accounts []AccountCandidate
	Certs    []CertCandidate
}

// AccountCandidate is one ACME account discovered in a client state directory.
type AccountCandidate struct {
	SourceID    string
	DefaultName string
	Material    AccountMaterial
	LoadError   string
}

// CertCandidate is one certificate discovered in a client state directory.
type CertCandidate struct {
	SourceID        string
	DefaultName     string
	AccountSourceID string
	Material        CertMaterial
	LoadError       string
}

// ClientOptions controls a unified client-directory import run.
type ClientOptions struct {
	Client    string // "" or "auto" to auto-detect
	Path      string
	Accounts  bool // when both Accounts and Certs are false, both are imported
	Certs     bool
	Only      []string
	Except    []string
	Map       map[string]string
	Name      string
	Directory string // optional fallback ACME directory URL (e.g. for uacme)
	DryRun    bool
	Force     bool
	Now       time.Time
	Config    *config.Config
	Verify    AccountVerifyFunc
}

// ImportReport is the full outcome of an ImportClient run.
type ImportReport struct {
	Client        string
	Detected      bool
	Results       []Result
	ConfigSnippet string
}

// DetectClient inspects root and returns the matching ACME client layout name.
// It returns an error if zero or more than one client layout matches.
func DetectClient(root string) (string, error) {
	if root == "" {
		return "", errors.New("import: path is required")
	}
	info, err := os.Stat(root)
	if err != nil {
		return "", fmt.Errorf("import: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("import: %s is not a directory", root)
	}

	var matches []string
	if looksLikeCertbot(root) {
		matches = append(matches, "certbot")
	}
	if looksLikeCaddy(root) {
		matches = append(matches, "caddy")
	}
	if looksLikeLego(root) {
		matches = append(matches, "lego")
	}
	if looksLikeDehydrated(root) {
		matches = append(matches, "dehydrated")
	}
	if looksLikeUacme(root) {
		matches = append(matches, "uacme")
	}
	if looksLikeACMESh(root) {
		matches = append(matches, "acme.sh")
	}
	sort.Strings(matches)

	switch len(matches) {
	case 0:
		return "", fmt.Errorf("import: could not detect ACME client layout in %s (specify one of: %s)", root, strings.Join(SupportedClients, ", "))
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("import: %s matches multiple ACME client layouts (%s); specify the client explicitly", root, strings.Join(matches, ", "))
	}
}

// DiscoverClient inspects root using the named client layout (or auto-detects
// when client is "" or "auto").
func DiscoverClient(client, root string, cfg *config.Config) (*Discovery, bool, error) {
	if root == "" {
		return nil, false, errors.New("import: path is required")
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, false, fmt.Errorf("import: %w", err)
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("import: %s is not a directory", root)
	}

	detected := false
	if client == "" || client == "auto" {
		var derr error
		client, derr = DetectClient(root)
		if derr != nil {
			return nil, false, derr
		}
		detected = true
	}

	var disc *Discovery
	switch client {
	case "acme.sh":
		disc, err = discoverACMESh(root, cfg)
	case "caddy":
		disc, err = discoverCaddy(root, cfg)
	case "certbot":
		disc, err = discoverCertbot(root, cfg)
	case "dehydrated":
		disc, err = discoverDehydrated(root, cfg)
	case "lego":
		disc, err = discoverLego(root, cfg)
	case "uacme":
		disc, err = discoverUacme(root, cfg)
	default:
		return nil, detected, fmt.Errorf("import: unknown client %q (supported: %s)", client, strings.Join(SupportedClients, ", "))
	}
	if err != nil {
		return nil, detected, err
	}
	return disc, detected, nil
}

// ImportClient discovers accounts and certificates from a foreign ACME client
// directory, resolves target names and filters, and imports selected items into
// store.
func ImportClient(ctx context.Context, store *storage.Store, opts ClientOptions) (*ImportReport, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	disc, detected, err := DiscoverClient(opts.Client, opts.Path, opts.Config)
	if err != nil {
		return nil, err
	}

	// Copy candidates so resolution/renaming does not mutate caller structures.
	accounts := append([]AccountCandidate(nil), disc.Accounts...)
	certs := append([]CertCandidate(nil), disc.Certs...)

	if fallbackDir := NormalizeDirectoryURL(opts.Directory); fallbackDir != "" {
		for i := range accounts {
			if accounts[i].Material.Directory == "" {
				accounts[i].Material.Directory = fallbackDir
			}
		}
		for i := range certs {
			if certs[i].Material.Directory == "" {
				certs[i].Material.Directory = fallbackDir
			}
		}
	}

	resolveAccountNames(accounts, opts.Config)
	for i := range certs {
		if certs[i].DefaultName == "" {
			certs[i].DefaultName = certs[i].SourceID
		}
		certs[i].Material.Name = certs[i].DefaultName
		certs[i].Material.Source = certs[i].SourceID
	}

	if err := applyTargetMaps(accounts, certs, opts.Map); err != nil {
		return nil, err
	}

	wantAccounts, wantCerts := opts.Accounts, opts.Certs
	if !wantAccounts && !wantCerts {
		wantAccounts, wantCerts = true, true
	}

	var selAccounts []AccountCandidate
	if wantAccounts {
		selAccounts = accounts
	}
	var selCerts []CertCandidate
	if wantCerts {
		selCerts = certs
	}

	if len(opts.Only) > 0 {
		selAccounts, selCerts, err = filterOnly(selAccounts, selCerts, opts.Only)
		if err != nil {
			return nil, err
		}
	}
	if len(opts.Except) > 0 {
		selAccounts, selCerts, err = filterExcept(selAccounts, selCerts, opts.Except)
		if err != nil {
			return nil, err
		}
	}

	if opts.Name != "" {
		total := len(selAccounts) + len(selCerts)
		if total != 1 {
			return nil, fmt.Errorf("import %s: --name requires exactly one selected item (matched %d); use --only or --map", disc.Client, total)
		}
		if err := config.ValidateStateName(opts.Name); err != nil {
			return nil, fmt.Errorf("import %s: invalid --name %q: %w", disc.Client, opts.Name, err)
		}
		if len(selAccounts) == 1 {
			oldName := selAccounts[0].Material.Name
			selAccounts[0].Material.Name = opts.Name
			selAccounts[0].Material.NameReason = "explicit"
			// Keep the full account slice updated for link computation.
			for i := range accounts {
				if accounts[i].SourceID == selAccounts[0].SourceID && accounts[i].Material.Name == oldName {
					accounts[i].Material.Name = opts.Name
				}
			}
		} else {
			selCerts[0].Material.Name = opts.Name
			selCerts[0].Material.NameReason = "explicit"
		}
	}

	if err := checkTargetCollisions(selAccounts, selCerts); err != nil {
		return nil, fmt.Errorf("import %s: %w", disc.Client, err)
	}

	if !opts.DryRun && (len(selAccounts) > 0 || len(selCerts) > 0) {
		if err := store.Init(); err != nil {
			return nil, err
		}
	}

	report := &ImportReport{
		Client:   disc.Client,
		Detected: detected,
		Results:  make([]Result, 0, len(selAccounts)+len(selCerts)),
	}

	// Track which accounts are available (imported, planned, or already stored)
	// so linked certificates record CertMeta.Account without creating dangling
	// references to accounts that were not imported.
	availableAccounts := map[string]bool{}
	var snippetAccounts []ConfigSnippetAccount
	for _, a := range selAccounts {
		if a.LoadError != "" {
			report.Results = append(report.Results, Result{
				Kind:       KindAccount,
				Source:     a.SourceID,
				Name:       a.Material.Name,
				NameReason: a.Material.NameReason,
				Status:     StatusFailed,
				Detail:     a.LoadError,
			})
			continue
		}
		res, resolved, err := importAccountMaterialsResolved(ctx, store, []AccountMaterial{a.Material}, AccountOptions{
			DryRun: opts.DryRun,
			Force:  opts.Force,
			Now:    opts.Now,
			Verify: opts.Verify,
		})
		if err != nil {
			return nil, err
		}
		report.Results = append(report.Results, res...)
		for i, r := range res {
			usable := r.Status == StatusImported || r.Status == StatusPlanned ||
				(r.Status == StatusSkipped && fileExists(store.AccountKeyPath(r.Name)))
			if usable {
				availableAccounts[r.Name] = true
				rm := resolved[i]
				snippetAccounts = append(snippetAccounts, ConfigSnippetAccount{
					Name:      r.Name,
					Directory: rm.Directory,
					Email:     rm.Email,
				})
			}
		}
	}

	// Build account lookup tables across all discovered accounts so certs can
	// link to accounts imported in this run or already present in the store.
	sourceToAccount := map[string]string{}
	dirCounts := map[string]int{}
	dirAccount := map[string]string{}
	for _, a := range accounts {
		sourceToAccount[a.SourceID] = a.Material.Name
		if norm := NormalizeDirectoryURL(a.Material.Directory); norm != "" {
			dirCounts[norm]++
			dirAccount[norm] = a.Material.Name
		}
		if fileExists(store.AccountKeyPath(a.Material.Name)) {
			availableAccounts[a.Material.Name] = true
		}
	}

	var snippetCerts []ConfigSnippetCert
	for _, c := range selCerts {
		suggestedAccount := ""
		if c.AccountSourceID != "" {
			suggestedAccount = sourceToAccount[c.AccountSourceID]
		}
		if suggestedAccount == "" && c.Material.Directory != "" {
			norm := NormalizeDirectoryURL(c.Material.Directory)
			if dirCounts[norm] == 1 {
				suggestedAccount = dirAccount[norm]
			}
		}
		if suggestedAccount == "" && len(accounts) == 1 && c.Material.Directory == "" {
			suggestedAccount = accounts[0].Material.Name
		}
		if suggestedAccount != "" && availableAccounts[suggestedAccount] {
			c.Material.Account = suggestedAccount
		}

		if c.LoadError != "" {
			report.Results = append(report.Results, Result{
				Kind:       KindCert,
				Source:     c.SourceID,
				Name:       c.Material.Name,
				NameReason: c.Material.NameReason,
				Status:     StatusFailed,
				Detail:     c.LoadError,
			})
			continue
		}
		res, err := ImportCertMaterials(store, []CertMaterial{c.Material}, CertOptions{
			DryRun: opts.DryRun,
			Force:  opts.Force,
			Now:    opts.Now,
		})
		if err != nil {
			return nil, err
		}
		report.Results = append(report.Results, res...)
		for _, r := range res {
			if r.Status != StatusFailed {
				snippetCerts = append(snippetCerts, ConfigSnippetCert{
					Name:      r.Name,
					Account:   suggestedAccount,
					Directory: c.Material.Directory,
					CertPEM:   c.Material.CertPEM,
				})
			}
		}
	}

	report.ConfigSnippet = RenderConfigSnippet(snippetAccounts, snippetCerts, opts.Config)
	return report, nil
}

type configuredAccountRef struct {
	name      string
	directory string
	email     string
}

func configuredAccountRefs(cfg *config.Config) []configuredAccountRef {
	if cfg == nil {
		return nil
	}
	var out []configuredAccountRef
	seen := map[string]bool{}
	for _, a := range cfg.Accounts {
		dir := a.Directory
		if dir == "" {
			caName := a.CA
			if caName == "" {
				caName = a.Name
			}
			if ca := config.CAProfiles(cfg.CAs)[caName]; ca != nil && ca.Type == "acme" {
				dir = ca.Directory
			}
		}
		if dir == "" {
			continue
		}
		seen[a.Name] = true
		out = append(out, configuredAccountRef{
			name:      a.Name,
			directory: NormalizeDirectoryURL(dir),
			email:     strings.TrimSpace(a.Email),
		})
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
			if seen[a.Name] || a.Directory == "" {
				continue
			}
			seen[a.Name] = true
			out = append(out, configuredAccountRef{
				name:      a.Name,
				directory: NormalizeDirectoryURL(a.Directory),
				email:     strings.TrimSpace(a.Email),
			})
		}
	}
	return out
}

func resolveAccountNames(accounts []AccountCandidate, cfg *config.Config) {
	cfgRefs := configuredAccountRefs(cfg)

	for i := range accounts {
		a := &accounts[i]
		a.Material.Source = a.SourceID
		normDir := NormalizeDirectoryURL(a.Material.Directory)
		a.Material.Directory = normDir

		if name, matched := matchConfiguredAccount(cfgRefs, normDir, a.Material.Email); matched {
			a.DefaultName = name
			a.Material.Name = name
			a.Material.NameReason = "matched config"
			continue
		}
		if normDir != "" {
			name := DefaultAccountNameForDirectory(normDir, cfg)
			a.DefaultName = name
			a.Material.Name = name
			if _, builtin := CAProfileForDirectory(normDir, cfg); builtin {
				a.Material.NameReason = "from CA profile"
			}
			continue
		}
		if a.DefaultName == "" {
			a.DefaultName = sanitizeStateToken(a.SourceID)
		}
		a.Material.Name = a.DefaultName
	}

	// Disambiguate colliding account names deterministically.
	counts := map[string]int{}
	for _, a := range accounts {
		counts[a.Material.Name]++
	}
	used := map[string]bool{}
	for _, a := range accounts {
		if counts[a.Material.Name] == 1 {
			used[a.Material.Name] = true
		}
	}
	for i := range accounts {
		base := accounts[i].Material.Name
		if counts[base] <= 1 {
			continue
		}
		candidate := disambiguatedAccountName(base, accounts[i])
		if used[candidate] {
			for n := 2; ; n++ {
				alt := fmt.Sprintf("%s-%d", base, n)
				if !used[alt] {
					candidate = alt
					break
				}
			}
		}
		used[candidate] = true
		accounts[i].DefaultName = candidate
		accounts[i].Material.Name = candidate
	}
}

func matchConfiguredAccount(refs []configuredAccountRef, normDir, email string) (string, bool) {
	if normDir == "" || len(refs) == 0 {
		return "", false
	}
	var dirMatches []configuredAccountRef
	var emailMatches []configuredAccountRef
	for _, r := range refs {
		if r.directory != normDir {
			continue
		}
		dirMatches = append(dirMatches, r)
		if email != "" && strings.EqualFold(r.email, email) {
			emailMatches = append(emailMatches, r)
		}
	}
	if len(emailMatches) == 1 {
		return emailMatches[0].name, true
	}
	if len(dirMatches) == 1 {
		return dirMatches[0].name, true
	}
	return "", false
}

func disambiguatedAccountName(base string, a AccountCandidate) string {
	if email := strings.TrimSpace(a.Material.Email); email != "" {
		local, _, _ := strings.Cut(email, "@")
		if tok := sanitizeStateToken(local); tok != "" && tok != "imported" {
			return base + "-" + tok
		}
	}
	src := a.SourceID
	if idx := strings.LastIndexByte(src, '/'); idx >= 0 {
		src = src[idx+1:]
	}
	if len(src) > 8 {
		src = src[:8]
	}
	if tok := sanitizeStateToken(src); tok != "" && tok != "imported" {
		return base + "-" + tok
	}
	return base + "-2"
}

func applyTargetMaps(accounts []AccountCandidate, certs []CertCandidate, mapping map[string]string) error {
	if len(mapping) == 0 {
		return nil
	}
	keys := make([]string, 0, len(mapping))
	for k := range mapping {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, src := range keys {
		dst := mapping[src]
		if err := config.ValidateStateName(dst); err != nil {
			return fmt.Errorf("--map %s=%s: invalid target name: %w", src, dst, err)
		}
		var acctHits []int
		for i, a := range accounts {
			if matchesPattern(KindAccount, a.SourceID, a.DefaultName, src) {
				acctHits = append(acctHits, i)
			}
		}
		var certHits []int
		for i, c := range certs {
			if matchesPattern(KindCert, c.SourceID, c.DefaultName, src) {
				certHits = append(certHits, i)
			}
		}
		total := len(acctHits) + len(certHits)
		if total == 0 {
			return fmt.Errorf("--map %q did not match any discovered account or certificate", src)
		}
		if total > 1 {
			return fmt.Errorf("--map %q matched multiple items; prefix with %s/ or %s/", src, KindAccount, KindCert)
		}
		if len(acctHits) == 1 {
			accounts[acctHits[0]].Material.Name = dst
			accounts[acctHits[0]].Material.NameReason = "mapped"
		} else {
			certs[certHits[0]].Material.Name = dst
			certs[certHits[0]].Material.NameReason = "mapped"
		}
	}
	return nil
}

func filterOnly(accounts []AccountCandidate, certs []CertCandidate, patterns []string) ([]AccountCandidate, []CertCandidate, error) {
	matched := make([]bool, len(patterns))
	var outAccounts []AccountCandidate
	for _, a := range accounts {
		keep := false
		for i, p := range patterns {
			if matchesPattern(KindAccount, a.SourceID, a.Material.Name, p) || matchesPattern(KindAccount, a.SourceID, a.DefaultName, p) {
				matched[i] = true
				keep = true
			}
		}
		if keep {
			outAccounts = append(outAccounts, a)
		}
	}
	var outCerts []CertCandidate
	for _, c := range certs {
		keep := false
		for i, p := range patterns {
			if matchesPattern(KindCert, c.SourceID, c.Material.Name, p) || matchesPattern(KindCert, c.SourceID, c.DefaultName, p) {
				matched[i] = true
				keep = true
			}
		}
		if keep {
			outCerts = append(outCerts, c)
		}
	}
	for i, ok := range matched {
		if !ok {
			return nil, nil, fmt.Errorf("--only %q did not match any candidate", patterns[i])
		}
	}
	return outAccounts, outCerts, nil
}

func filterExcept(accounts []AccountCandidate, certs []CertCandidate, patterns []string) ([]AccountCandidate, []CertCandidate, error) {
	matched := make([]bool, len(patterns))
	var outAccounts []AccountCandidate
	for _, a := range accounts {
		drop := false
		for i, p := range patterns {
			if matchesPattern(KindAccount, a.SourceID, a.Material.Name, p) || matchesPattern(KindAccount, a.SourceID, a.DefaultName, p) {
				matched[i] = true
				drop = true
			}
		}
		if !drop {
			outAccounts = append(outAccounts, a)
		}
	}
	var outCerts []CertCandidate
	for _, c := range certs {
		drop := false
		for i, p := range patterns {
			if matchesPattern(KindCert, c.SourceID, c.Material.Name, p) || matchesPattern(KindCert, c.SourceID, c.DefaultName, p) {
				matched[i] = true
				drop = true
			}
		}
		if !drop {
			outCerts = append(outCerts, c)
		}
	}
	for i, ok := range matched {
		if !ok {
			return nil, nil, fmt.Errorf("--except %q did not match any candidate", patterns[i])
		}
	}
	return outAccounts, outCerts, nil
}

func matchesPattern(kind, sourceID, targetName, pattern string) bool {
	if pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, KindAccount+"/") {
		if kind != KindAccount {
			return false
		}
		rest := strings.TrimPrefix(pattern, KindAccount+"/")
		return rest == sourceID || rest == targetName
	}
	if strings.HasPrefix(pattern, KindCert+"/") {
		if kind != KindCert {
			return false
		}
		rest := strings.TrimPrefix(pattern, KindCert+"/")
		return rest == sourceID || rest == targetName
	}
	return pattern == sourceID || pattern == targetName
}

func checkTargetCollisions(accounts []AccountCandidate, certs []CertCandidate) error {
	seenAcct := map[string]string{}
	for _, a := range accounts {
		if prev, dup := seenAcct[a.Material.Name]; dup {
			return fmt.Errorf("duplicate target account name %q (from %q and %q); disambiguate with --map", a.Material.Name, prev, a.SourceID)
		}
		seenAcct[a.Material.Name] = a.SourceID
	}
	seenCert := map[string]string{}
	for _, c := range certs {
		if prev, dup := seenCert[c.Material.Name]; dup {
			return fmt.Errorf("duplicate target certificate name %q (from %q and %q); disambiguate with --map", c.Material.Name, prev, c.SourceID)
		}
		seenCert[c.Material.Name] = c.SourceID
	}
	return nil
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// walkAccountDirsBounded walks root up to maxDepth directory levels, skipping
// symlinks to avoid loops or escaping the source tree, and calls fn for every
// directory containing markerFile.
func walkAccountDirsBounded(root, markerFile string, maxDepth int, fn func(dir, rel string)) error {
	var walk func(cur, rel string, depth int) error
	walk = func(cur, rel string, depth int) error {
		if depth > maxDepth {
			return nil
		}
		if rel != "" && fileExists(filepath.Join(cur, markerFile)) {
			fn(cur, filepath.ToSlash(rel))
			return nil
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 || !e.IsDir() {
				continue
			}
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			nextRel := e.Name()
			if rel != "" {
				nextRel = filepath.Join(rel, e.Name())
			}
			if err := walk(filepath.Join(cur, e.Name()), nextRel, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(root, "", 0)
}
