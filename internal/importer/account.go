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
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// AccountMaterial is one ACME account ready to be copied into gibcert's
// canonical account store.
type AccountMaterial struct {
	Source     string
	Name       string
	NameReason string
	KeyRaw     []byte
	Directory  string
	Email      string
	URL        string
	Status     string
	CreatedAt  time.Time
}

// VerifiedAccount is the authoritative account state returned by an ACME CA
// during an opt-in --verify lookup (onlyReturnExisting: true).
type VerifiedAccount struct {
	URL    string
	Status string
	Email  string
}

// AccountVerifyFunc performs a read-only ACME account lookup against directory
// using key. account is the gibcert account name the key is imported as, so the
// lookup can honor that account's connection settings.
type AccountVerifyFunc func(ctx context.Context, account, directory string, key crypto.Signer) (*VerifiedAccount, error)

// AccountOptions controls ACME account imports.
type AccountOptions struct {
	DryRun bool
	Force  bool
	Now    time.Time
	Verify AccountVerifyFunc
}

// AccountFileOptions controls importing a single ACME account key file (PEM or
// Certbot JWK JSON).
type AccountFileOptions struct {
	Name      string
	KeyPath   string
	Directory string
	Email     string
	URL       string
	DryRun    bool
	Force     bool
	Now       time.Time
	Verify    AccountVerifyFunc
}

// ImportAccountFile imports a single ACME account key file (PEM or JWK) into
// gibcert's canonical account store.
func ImportAccountFile(ctx context.Context, store *storage.Store, opts AccountFileOptions) ([]Result, error) {
	rep, err := ImportAccountFileWithReport(ctx, store, opts, nil)
	if err != nil {
		return nil, err
	}
	return rep.Results, nil
}

// ImportAccountFileWithReport imports a single ACME account key file and
// returns a full ImportReport including a starter config snippet.
func ImportAccountFileWithReport(ctx context.Context, store *storage.Store, opts AccountFileOptions, cfg *config.Config) (*ImportReport, error) {
	if opts.Name == "" {
		return nil, errors.New("import account: --name is required")
	}
	if opts.KeyPath == "" {
		return nil, errors.New("import account: --key is required")
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}

	source := filepath.Base(opts.KeyPath)
	raw, err := os.ReadFile(opts.KeyPath)
	if err != nil {
		return &ImportReport{
			Client: "account",
			Results: []Result{{
				Kind:   KindAccount,
				Source: source,
				Name:   opts.Name,
				Status: StatusFailed,
				Detail: fmt.Sprintf("read key: %v", err),
			}},
		}, nil
	}

	m := AccountMaterial{
		Source:    source,
		Name:      opts.Name,
		KeyRaw:    raw,
		Directory: CanonicalDirectoryURL(opts.Directory, cfg),
		Email:     strings.TrimSpace(opts.Email),
		URL:       strings.TrimSpace(opts.URL),
	}
	res, resolved, err := importAccountMaterialsResolved(ctx, store, []AccountMaterial{m}, AccountOptions{
		DryRun: opts.DryRun,
		Force:  opts.Force,
		Now:    opts.Now,
		Verify: opts.Verify,
	})
	if err != nil {
		return nil, err
	}
	var snippetAccounts []ConfigSnippetAccount
	if len(res) == 1 && res[0].Status != StatusFailed {
		snippetAccounts = append(snippetAccounts, ConfigSnippetAccount{
			Name:      resolved[0].Name,
			Directory: resolved[0].Directory,
			Email:     resolved[0].Email,
		})
	}
	return &ImportReport{
		Client:        "account",
		Results:       res,
		ConfigSnippet: RenderConfigSnippet(snippetAccounts, nil, cfg),
	}, nil
}

// ImportAccountMaterials validates and imports ACME accounts into gibcert's
// canonical account store. Per-account failures are returned as Result entries.
func ImportAccountMaterials(ctx context.Context, store *storage.Store, materials []AccountMaterial, opts AccountOptions) ([]Result, error) {
	res, _, err := importAccountMaterialsResolved(ctx, store, materials, opts)
	return res, err
}

func importAccountMaterialsResolved(ctx context.Context, store *storage.Store, materials []AccountMaterial, opts AccountOptions) ([]Result, []AccountMaterial, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if !opts.DryRun {
		if err := store.Init(); err != nil {
			return nil, nil, err
		}
	}
	out := make([]Result, 0, len(materials))
	resolved := make([]AccountMaterial, 0, len(materials))
	for _, m := range materials {
		r, rm := importAccountMaterial(ctx, store, m, opts)
		out = append(out, r)
		resolved = append(resolved, rm)
	}
	return out, resolved, nil
}

func importAccountMaterial(ctx context.Context, store *storage.Store, m AccountMaterial, opts AccountOptions) (Result, AccountMaterial) {
	r := Result{
		Kind:       KindAccount,
		Source:     m.Source,
		Name:       m.Name,
		NameReason: m.NameReason,
	}
	if r.Source == "" {
		r.Source = m.Name
	}
	if m.Name == "" {
		r.Status = StatusFailed
		r.Detail = "name is required"
		return r, m
	}
	if err := config.ValidateStateName(m.Name); err != nil {
		r.Status = StatusFailed
		r.Detail = fmt.Sprintf("invalid name: %v", err)
		return r, m
	}
	if m.Status != "" && !strings.EqualFold(m.Status, "valid") && !opts.Force {
		r.Status = StatusSkipped
		r.Detail = fmt.Sprintf("source account status is %q (use --force to import anyway)", m.Status)
		return r, m
	}
	if len(m.KeyRaw) == 0 {
		r.Status = StatusFailed
		r.Detail = "account key is required"
		return r, m
	}
	signer, err := ParsePrivateKey(m.KeyRaw)
	if err != nil {
		r.Status = StatusFailed
		r.Detail = fmt.Sprintf("parse account key: %v", err)
		return r, m
	}
	if err := ValidateACMEAccountKey(signer); err != nil {
		r.Status = StatusFailed
		r.Detail = err.Error()
		return r, m
	}

	keyPath := store.AccountKeyPath(m.Name)
	metaPath := store.AccountMetaPath(m.Name)
	existingKey := fileExists(keyPath)
	existingMeta := fileExists(metaPath)
	if (existingKey || existingMeta) && !opts.Force {
		r.Status = StatusSkipped
		r.Detail = "account already in store (use --force to overwrite)"
		if existingKey && !storedAccountKeyMatches(store, m.Name, signer) {
			r.Detail = "a different account key is stored under this name (import under another name to keep both, or use --force to overwrite)"
		}
		return r, m
	}

	directory := strings.TrimSpace(m.Directory)
	accountURL := strings.TrimSpace(m.URL)
	if isRetiredAccountURL(accountURL) {
		accountURL = ""
	}
	email := strings.TrimSpace(m.Email)
	verified := false

	if opts.Verify != nil {
		if directory == "" {
			r.Status = StatusFailed
			r.Detail = "cannot verify account without an ACME directory URL"
			return r, m
		}
		v, err := opts.Verify(ctx, m.Name, directory, signer)
		if err != nil {
			r.Status = StatusFailed
			r.Detail = fmt.Sprintf("verify at CA: %v", err)
			return r, m
		}
		if v.Status != "" && !strings.EqualFold(v.Status, "valid") {
			r.Status = StatusFailed
			r.Detail = fmt.Sprintf("CA reports account status %q", v.Status)
			return r, m
		}
		if accountURL != "" && v.URL != "" && accountURL != v.URL {
			r.Status = StatusFailed
			r.Detail = fmt.Sprintf("CA account URL %q differs from recorded %q", v.URL, accountURL)
			return r, m
		}
		if accountURL == "" && v.URL != "" {
			accountURL = v.URL
		}
		if email == "" && v.Email != "" {
			email = v.Email
		}
		verified = true
	}

	m.Directory = directory
	m.URL = accountURL
	m.Email = email

	detail := describeAccount(signer.Public(), email, accountURL, directory, verified)
	if opts.DryRun {
		r.Status = StatusPlanned
		r.Detail = detail
		return r, m
	}

	if err := os.MkdirAll(store.AccountDir(m.Name), 0o700); err != nil {
		r.Status = StatusFailed
		r.Detail = fmt.Sprintf("create account dir: %v", err)
		return r, m
	}
	if existingKey && opts.Force {
		if _, _, err := storage.ArchiveAccountKey(keyPath, opts.Now); err != nil {
			r.Status = StatusFailed
			r.Detail = fmt.Sprintf("archive existing account key: %v", err)
			return r, m
		}
	}
	if err := storage.WriteKey(keyPath, signer); err != nil {
		r.Status = StatusFailed
		r.Detail = fmt.Sprintf("write account key: %v", err)
		return r, m
	}
	createdAt := m.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = opts.Now.UTC()
	}
	if err := store.SaveAccountMeta(m.Name, storage.AccountMeta{
		URL:       accountURL,
		Email:     email,
		Directory: directory,
		CreatedAt: createdAt,
	}); err != nil {
		r.Status = StatusFailed
		r.Detail = fmt.Sprintf("write account meta: %v", err)
		return r, m
	}

	r.Status = StatusImported
	r.Detail = detail
	return r, m
}

// storedAccountKeyMatches reports whether the account stored under name holds
// the same key as key.
func storedAccountKeyMatches(store *storage.Store, name string, key crypto.Signer) bool {
	stored, err := storage.ReadKey(store.AccountKeyPath(name))
	if err != nil {
		return false
	}
	pub, ok := stored.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(key.Public())
}

func describeAccount(pub crypto.PublicKey, email, accountURL, directory string, verified bool) string {
	parts := []string{DescribeKey(pub)}
	if email != "" {
		parts = append(parts, "email "+email)
	}
	if accountURL != "" {
		parts = append(parts, "url "+accountURL)
	} else {
		parts = append(parts, "url pending lookup")
	}
	if directory != "" {
		parts = append(parts, "directory "+directory)
	}
	if verified {
		parts = append(parts, "verified")
	}
	return strings.Join(parts, "; ")
}

func firstMailto(contacts []string) string {
	for _, c := range contacts {
		c = strings.TrimSpace(c)
		if len(c) >= len("mailto:") && strings.EqualFold(c[:len("mailto:")], "mailto:") {
			if addr := strings.TrimSpace(c[len("mailto:"):]); addr != "" {
				return addr
			}
		}
	}
	return ""
}
