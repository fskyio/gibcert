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

package acmeclient

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/acme"

	"gitfield.org/fsky/gibcert/internal/buildinfo"
	"gitfield.org/fsky/gibcert/internal/secrets"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// Client bundles a low-level ACME client (internal/acme) with the account it
// acts as. internal/acme keeps the stateless client (directory + HTTP transport)
// separate from the account (key + URL); this wrapper carries the pair so the
// rest of the package -- and cmd/gibcert -- hold a single handle.
type Client struct {
	acme    *acme.Client
	account acme.Account
}

// DirectoryURL returns the ACME directory URL the client is bound to.
func (c *Client) DirectoryURL() string { return c.acme.Directory }

// AccountURL returns the registered account's URL (the JWS "kid").
func (c *Client) AccountURL() string { return c.account.Location }

type AccountOptions struct {
	Name         string
	DirectoryURL string
	ProxyURL     string
	Email        string
	EAB          *EABOptions
	HTTPClient   *http.Client
}

type EABOptions struct {
	KID                      string
	HMACKeyFile              string
	HMACKeyValue             string
	HMACKeyEnv               string
	HMACKeyCommand           []string
	HMACKeySystemdCredential string
}

// AccountLookup holds the result of a read-only ACME account lookup
// (onlyReturnExisting: true, RFC 8555 section 7.3.1).
type AccountLookup struct {
	URL     string
	Status  string
	Contact []string
	Email   string
}

// AccountThumbprint returns the RFC 7638 SHA-256 JWK thumbprint of an ACME
// account private key.
func AccountThumbprint(key crypto.Signer) (string, error) {
	if key == nil {
		return "", errors.New("account key is nil")
	}
	return (&acme.Account{PrivateKey: key}).Thumbprint()
}

// LookupAccount queries an ACME CA for an existing account bound to key without
// registering a new account.
func LookupAccount(ctx context.Context, directoryURL string, key crypto.Signer, httpClient *http.Client) (*AccountLookup, error) {
	if directoryURL == "" {
		return nil, errors.New("directory URL is required")
	}
	client := newACMEClient(directoryURL, httpClient)
	acct, err := client.GetAccount(ctx, acme.Account{PrivateKey: key})
	if err != nil {
		return nil, err
	}
	return &AccountLookup{
		URL:     acct.Location,
		Status:  acct.Status,
		Contact: acct.Contact,
		Email:   firstContactEmail(acct.Contact),
	}, nil
}

func firstContactEmail(contacts []string) string {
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

func LoadOrRegister(ctx context.Context, store *storage.Store, opts AccountOptions) (*Client, error) {
	accountName := opts.Name
	directoryURL := opts.DirectoryURL
	email := opts.Email

	if err := os.MkdirAll(store.AccountDir(accountName), 0o700); err != nil {
		return nil, fmt.Errorf("account dir: %w", err)
	}

	key, keyExisted, err := loadOrCreateAccountKey(store, accountName)
	if err != nil {
		return nil, err
	}

	httpClient := opts.HTTPClient
	if httpClient == nil && opts.ProxyURL != "" {
		httpClient, err = HTTPClientForProxy(opts.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("configure proxy: %w", err)
		}
	}

	client := newACMEClient(directoryURL, httpClient)
	account := acme.Account{PrivateKey: key}

	meta, err := store.LoadAccountMeta(accountName)
	if err == nil && meta.URL != "" && meta.Directory == directoryURL {
		account.Location = meta.URL
		if meta.Email == email {
			return &Client{acme: client, account: account}, nil
		}
		if email != "" {
			account.Contact = []string{"mailto:" + email}
		}
		updated, err := client.UpdateAccount(ctx, account)
		if err != nil {
			return nil, fmt.Errorf("update account: %w", err)
		}
		if err := saveAccountMeta(store, accountName, updated.Location, email, directoryURL); err != nil {
			return nil, err
		}
		return &Client{acme: client, account: updated}, nil
	}

	// If an account key already exists locally without a cached URL for this
	// directory (for example, an imported bare key), try a read-only lookup
	// first. That recovers the account URL without needing one-time EAB
	// credentials and detects deactivated accounts cleanly.
	if keyExisted {
		existing, gerr := client.GetAccount(ctx, account)
		if gerr == nil {
			if existing.Status != "" && existing.Status != acme.StatusValid {
				return nil, fmt.Errorf("account %q has status %q at CA", accountName, existing.Status)
			}
			if existing.Location != "" {
				if email != "" && firstContactEmail(existing.Contact) != email {
					existing.Contact = []string{"mailto:" + email}
					updated, uerr := client.UpdateAccount(ctx, existing)
					if uerr != nil {
						return nil, fmt.Errorf("update account: %w", uerr)
					}
					existing = updated
				}
				if err := saveAccountMeta(store, accountName, existing.Location, email, directoryURL); err != nil {
					return nil, err
				}
				return &Client{acme: client, account: existing}, nil
			}
		} else {
			var prob acme.Problem
			if !errors.As(gerr, &prob) || prob.Type != acme.ProblemTypeAccountDoesNotExist {
				return nil, fmt.Errorf("look up existing account: %w", gerr)
			}
		}
	}

	account.TermsOfServiceAgreed = true
	if email != "" {
		account.Contact = []string{"mailto:" + email}
	}
	if opts.EAB != nil {
		eab, err := eabFor(ctx, opts.EAB)
		if err != nil {
			return nil, err
		}
		if err := account.SetExternalAccountBinding(ctx, client, eab); err != nil {
			return nil, fmt.Errorf("set external account binding: %w", err)
		}
	}

	// NewAccount returns the existing account when the key is already
	// registered (the server replies 200 per RFC 8555 section 7.3), so there is no
	// separate "already exists" path to handle as there was on x/crypto.
	registered, err := client.NewAccount(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("register account: %w", err)
	}

	if err := saveAccountMeta(store, accountName, registered.Location, email, directoryURL); err != nil {
		return nil, err
	}
	return &Client{acme: client, account: registered}, nil
}

func loadOrCreateAccountKey(store *storage.Store, accountName string) (crypto.Signer, bool, error) {
	keyPath := store.AccountKeyPath(accountName)
	if _, err := os.Stat(keyPath); err == nil {
		key, err := storage.ReadKey(keyPath)
		if err != nil {
			return nil, true, fmt.Errorf("read account key: %w", err)
		}
		return key, true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	key, err := storage.GenerateAccountKey()
	if err != nil {
		return nil, false, fmt.Errorf("generate account key: %w", err)
	}
	if err := storage.WriteKey(keyPath, key); err != nil {
		return nil, false, fmt.Errorf("write account key: %w", err)
	}
	return key, false, nil
}

// eabFor builds the external-account-binding from the resolved HMAC secret.
// internal/acme base64url-decodes EAB.MACKey before signing, while the
// pre-migration code passed the resolved secret bytes to x/crypto as the raw
// HMAC key; re-encoding here round-trips back to those exact key bytes so the
// binding signature is unchanged across the migration.
func eabFor(ctx context.Context, eab *EABOptions) (acme.EAB, error) {
	key, err := loadEABHMACKey(ctx, eab)
	if err != nil {
		return acme.EAB{}, err
	}
	return acme.EAB{
		KeyID:  eab.KID,
		MACKey: base64.RawURLEncoding.EncodeToString(key),
	}, nil
}

func loadEABHMACKey(ctx context.Context, eab *EABOptions) ([]byte, error) {
	value, err := (secrets.Source{
		File:              eab.HMACKeyFile,
		Value:             eab.HMACKeyValue,
		Env:               eab.HMACKeyEnv,
		Command:           eab.HMACKeyCommand,
		SystemdCredential: eab.HMACKeySystemdCredential,
	}).Resolve(ctx)
	if err != nil {
		return nil, fmt.Errorf("read eab hmac-key: %w", err)
	}
	return []byte(value), nil
}

func LoadExisting(ctx context.Context, store *storage.Store, accountName, directoryURL string) (*Client, error) {
	return loadExisting(ctx, store, accountName, directoryURL, nil)
}

func loadExisting(ctx context.Context, store *storage.Store, accountName, directoryURL string, httpClient *http.Client) (*Client, error) {
	key, err := storage.ReadKey(store.AccountKeyPath(accountName))
	if err != nil {
		return nil, fmt.Errorf("read account key: %w", err)
	}
	client := newACMEClient(directoryURL, httpClient)
	account := acme.Account{PrivateKey: key}

	if meta, err := store.LoadAccountMeta(accountName); err == nil && meta.URL != "" {
		account.Location = meta.URL
		return &Client{acme: client, account: account}, nil
	}

	// No stored account URL (e.g. metadata was never written): recover it from
	// the CA using the account key, which internal/acme needs to sign account-key
	// requests such as revocation.
	account, err = client.GetAccount(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("look up existing account: %w", err)
	}
	return &Client{acme: client, account: account}, nil
}

func RotateAccountKey(ctx context.Context, store *storage.Store, accountName, directoryURL string, httpClient *http.Client, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	if err := os.MkdirAll(store.AccountDir(accountName), 0o700); err != nil {
		return fmt.Errorf("account dir: %w", err)
	}
	keyPath := store.AccountKeyPath(accountName)
	nextPath := store.AccountKeyNextPath(accountName)
	oldKey, err := storage.ReadKey(keyPath)
	if err != nil {
		return fmt.Errorf("read account key: %w", err)
	}
	newKey, err := storage.GenerateAccountKey()
	if err != nil {
		return fmt.Errorf("generate account key: %w", err)
	}
	if err := storage.WriteKey(nextPath, newKey); err != nil {
		return fmt.Errorf("write staged account key: %w", err)
	}

	client := newACMEClient(directoryURL, httpClient)
	account := acme.Account{PrivateKey: oldKey}
	if meta, err := store.LoadAccountMeta(accountName); err == nil && meta.URL != "" {
		account.Location = meta.URL
	} else {
		account, err = client.GetAccount(ctx, account)
		if err != nil {
			_ = os.Remove(nextPath)
			return fmt.Errorf("look up existing account: %w", err)
		}
	}

	if _, err := client.AccountKeyRollover(ctx, account, newKey); err != nil {
		_ = os.Remove(nextPath)
		return fmt.Errorf("account key rollover: %w", err)
	}
	archive, archived, err := storage.ArchiveAccountKey(keyPath, time.Now())
	if err != nil {
		return fmt.Errorf("archive previous account key: %w", err)
	}
	if err := os.Rename(nextPath, keyPath); err != nil {
		return fmt.Errorf("promote staged account key: %w", err)
	}
	if archived {
		fmt.Fprintf(out, "archived previous account key: %s\n", archive)
	}
	fmt.Fprintf(out, "rotated account key for %s\n", accountName)
	return nil
}

// DeactivateAccount deactivates an account at the CA. This cannot be undone:
// the CA refuses every further request signed by the account key, so the
// account can no longer order certificates or revoke the ones it issued. Local
// state is not touched; the caller removes it once this returns nil.
//
// The reply must report the account as deactivated. Anything else is an
// error, so a caller never discards the key of an account that may still be
// live.
func DeactivateAccount(ctx context.Context, store *storage.Store, accountName, directoryURL string, httpClient *http.Client) error {
	client, err := loadExisting(ctx, store, accountName, directoryURL, httpClient)
	if err != nil {
		return err
	}
	deactivated, err := client.acme.DeactivateAccount(ctx, client.account)
	if err != nil {
		return fmt.Errorf("deactivate account: %w", err)
	}
	if deactivated.Status != acme.StatusDeactivated {
		return fmt.Errorf("deactivate account: CA reported status %q, want %q", deactivated.Status, acme.StatusDeactivated)
	}
	return nil
}

// HTTPClientForProxy returns an HTTP client configured to route ACME requests
// through proxyURL (http, https, socks5, or socks5h). When proxyURL is empty,
// it returns a client with the standard default timeout and transport.
func HTTPClientForProxy(proxyURL string) (*http.Client, error) {
	if proxyURL == "" {
		return &http.Client{Timeout: 30 * time.Second}, nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy URL %q: %w", proxyURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy URL %q must include a host", proxyURL)
	}
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = http.ProxyURL(u)
	return &http.Client{
		Transport: tr,
		Timeout:   90 * time.Second,
	}, nil
}

func newACMEClient(directoryURL string, httpClient *http.Client) *acme.Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &acme.Client{
		Directory:  directoryURL,
		HTTPClient: httpClient,
		UserAgent:  buildinfo.UserAgent(),
	}
}

func saveAccountMeta(store *storage.Store, accountName, url, email, directoryURL string) error {
	if err := store.SaveAccountMeta(accountName, storage.AccountMeta{
		URL:       url,
		Email:     email,
		Directory: directoryURL,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("save account meta: %w", err)
	}
	return nil
}
