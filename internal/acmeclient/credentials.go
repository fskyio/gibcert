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
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"gitfield.org/fsky/gibcert/internal/acme"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// credentialPath encodes a downloaded chain as one path of a credential list.
func credentialPath(properties []byte, chain [][]byte, leaf *x509.Certificate) []byte {
	// A plain Merkle Tree Certificate chain may include the CA. That is the
	// trust anchor, which the format leaves out.
	if len(properties) == 0 && isMerkleTreeCertificate(leaf) {
		chain = chain[:1]
	}
	var chainPEM []byte
	for _, der := range chain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return storage.CredentialPath(properties, chainPEM)
}

// OptionalAlternatesReady reports whether FetchOptionalAlternates has something
// to request for a stored certificate at the given time.
func OptionalAlternatesReady(store *storage.Store, certName string, now time.Time) bool {
	meta, err := store.LoadCertMeta(certName)
	return err == nil && meta.RevokedAt == nil && slices.ContainsFunc(meta.OptionalAlternates, func(alt storage.CertOptionalAlternate) bool {
		return alt.Ready(now)
	})
}

// FetchOptionalAlternates requests the optional alternate chains the CA offered
// for a stored certificate, such as the landmark-relative form of a Merkle Tree
// Certificate, and puts each available one at the front of the credential list.
// It never waits: a chain the CA has not finished, or failed to deliver, stays
// recorded for a later call. The caller holds the state lock.
func FetchOptionalAlternates(ctx context.Context, store *storage.Store, certName string, httpClient *http.Client, now time.Time, out io.Writer) error {
	meta, err := store.LoadCertMeta(certName)
	if err != nil {
		return fmt.Errorf("load cert metadata: %w", err)
	}
	client, err := loadExisting(ctx, store, meta.Account, meta.Directory, httpClient)
	if err != nil {
		return err
	}
	paths := store.CertPaths(certName)
	leaf, err := readLeafCert(paths.Cert)
	if err != nil {
		return err
	}
	key, err := storage.ReadKey(paths.Key)
	if err != nil {
		return fmt.Errorf("read privkey: %w", err)
	}
	list, err := storage.ReadCredentialList(paths)
	if err != nil {
		return fmt.Errorf("read credential list: %w", err)
	}

	var errs []error
	var waiting []storage.CertOptionalAlternate
	var addedPaths []byte
	for _, alt := range meta.OptionalAlternates {
		if !alt.Ready(now) {
			waiting = append(waiting, alt)
			continue
		}
		path, err := client.fetchOptionalAlternate(ctx, alt.URL, leaf, key, meta.Names, now)
		var pending *acme.CertificatePendingError
		switch {
		case errors.As(err, &pending):
			alt.RetryAfter = nil
			if !pending.RetryAfter.IsZero() {
				at := pending.RetryAfter.UTC()
				alt.RetryAfter = &at
			}
			waiting = append(waiting, alt)
			fmt.Fprintf(out, "%s: optional certificate chain not available yet\n", certName)
		case err != nil:
			waiting = append(waiting, alt)
			errs = append(errs, err)
		default:
			// An earlier run may have stored it without recording that.
			// Collect new paths in order and prepend them together so multiple
			// optional alternates keep their advertised preference order.
			if !bytes.Contains(list, path) && !bytes.Contains(addedPaths, path) {
				addedPaths = append(addedPaths, path...)
			}
			fmt.Fprintf(out, "%s: added optional certificate chain to %s\n", certName, paths.CredentialList)
		}
	}
	if len(addedPaths) > 0 {
		list = append(addedPaths, list...)
		if err := storage.WriteFileAtomic(paths.CredentialList, list, 0o644); err != nil {
			return errors.Join(append(errs, fmt.Errorf("write credential list: %w", err))...)
		}
	}
	meta.OptionalAlternates = waiting
	if err := store.SaveCertMeta(certName, *meta); err != nil {
		errs = append(errs, fmt.Errorf("save cert metadata: %w", err))
	}
	return errors.Join(errs...)
}

// fetchOptionalAlternate downloads one optional alternate of leaf and returns it
// as a credential list path.
func (c *Client) fetchOptionalAlternate(ctx context.Context, url string, leaf *x509.Certificate, key crypto.Signer, names []string, now time.Time) ([]byte, error) {
	downloaded, err := c.acme.GetSingleCertificateChain(ctx, c.account, url)
	if err != nil {
		return nil, fmt.Errorf("download optional certificate chain: %w", err)
	}
	chain, err := pemChainToDER(downloaded.ChainPEM)
	if err != nil {
		return nil, fmt.Errorf("optional certificate chain: %w", err)
	}
	alternate, err := validateIssuedChain(chain, key, names, now)
	if err != nil {
		return nil, fmt.Errorf("validate optional certificate chain: %w", err)
	}
	if alternate.SerialNumber.Cmp(leaf.SerialNumber) != 0 || !bytes.Equal(alternate.RawIssuer, leaf.RawIssuer) {
		return nil, errors.New("optional certificate chain is for a different certificate")
	}
	return credentialPath(downloaded.Properties, chain, alternate), nil
}
