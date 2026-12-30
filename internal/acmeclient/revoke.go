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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"gitfield.org/fsky/gibcert/internal/acme"

	"gitfield.org/fsky/gibcert/internal/storage"
)

func Revoke(ctx context.Context, store *storage.Store, certName, accountName, directoryURL, reason string) error {
	return RevokeWithClient(ctx, store, certName, accountName, directoryURL, reason, nil)
}

func RevokeWithClient(ctx context.Context, store *storage.Store, certName, accountName, directoryURL, reason string, httpClient *http.Client) error {
	cert, err := recoverLeafCert(store, certName)
	if err != nil {
		return err
	}
	client, err := loadExisting(ctx, store, accountName, directoryURL, httpClient)
	if err != nil {
		return withCertKeyHint(certName, err)
	}
	if err := revokeAtCA(ctx, client.acme, client.account, cert, client.account.PrivateKey, reason); err != nil {
		return withCertKeyHint(certName, err)
	}
	return recordRevocation(store, certName, accountName, directoryURL, reason, cert, false)
}

// RevokeWithCertKey revokes a stored certificate with a request signed by the
// key of the certificate itself (RFC 8555 section 7.6). It does not use the ACME
// account, which may be lost, deactivated or unknown.
func RevokeWithCertKey(ctx context.Context, store *storage.Store, certName, directoryURL, reason string, httpClient *http.Client) error {
	cert, err := recoverLeafCert(store, certName)
	if err != nil {
		return err
	}
	key, err := storage.ReadKey(store.CertPaths(certName).Key)
	if err != nil {
		return fmt.Errorf("read certificate key: %w", err)
	}
	if !storage.KeyMatchesCert(key, cert) {
		return fmt.Errorf("the stored privkey.pem of %s is not the key of its cert.pem and cannot revoke it", certName)
	}
	if err := revokeAtCA(ctx, newACMEClient(directoryURL, httpClient), acme.Account{}, cert, key, reason); err != nil {
		return fmt.Errorf("%s: %w", directoryURL, err)
	}
	return recordRevocation(store, certName, "", directoryURL, reason, cert, true)
}

// withCertKeyHint points to RevokeWithCertKey if err is about the account.
func withCertKeyHint(certName string, err error) error {
	var prob acme.Problem
	refused := errors.As(err, &prob) && (prob.Type == acme.ProblemTypeAccountDoesNotExist || prob.Type == acme.ProblemTypeUnauthorized)
	if !refused && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fmt.Errorf("%w (`gibcert revoke --cert-key %s` does not need the account)", err, certName)
}

func recoverLeafCert(store *storage.Store, certName string) (*x509.Certificate, error) {
	if err := store.RecoverCert(certName); err != nil {
		return nil, err
	}
	return readLeafCert(store.CertPaths(certName).Cert)
}

// revokeAtCA asks the CA to revoke cert. internal/acme signs for the account if
// key is that of the account, and with the bare key otherwise.
func revokeAtCA(ctx context.Context, client *acme.Client, account acme.Account, cert *x509.Certificate, key crypto.Signer, reason string) error {
	err := client.RevokeCertificate(ctx, account, cert, key, RevocationReason(reason))
	// An earlier attempt may have succeeded without being recorded, for example
	// because its reply was lost. Record it now.
	var prob acme.Problem
	if err != nil && (!errors.As(err, &prob) || prob.Type != acme.ProblemTypeAlreadyRevoked) {
		return fmt.Errorf("revoke certificate: %w", err)
	}
	return nil
}

func recordRevocation(store *storage.Store, certName, accountName, directoryURL, reason string, cert *x509.Certificate, retireKey bool) error {
	meta, err := store.LoadCertMeta(certName)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("load cert metadata: %w", err)
		}
		meta = &storage.CertMeta{
			Name:      certName,
			Account:   accountName,
			Directory: directoryURL,
		}
	}
	describeLeaf(meta, cert)
	// A retired key stays retired, whatever the reason of a later revocation.
	meta.RetireKey = retireKey || meta.KeyRetired()
	if meta.RevokedAt == nil {
		now := time.Now().UTC()
		meta.RevokedAt = &now
	}
	meta.RevocationReason = reason
	meta.OptionalAlternates = nil
	if err := store.SaveCertMeta(certName, *meta); err != nil {
		return fmt.Errorf("save cert metadata: %w", err)
	}
	return nil
}

func RevocationReason(reason string) int {
	switch reason {
	case "key-compromise":
		return acme.ReasonKeyCompromise
	case "ca-compromise":
		return acme.ReasonCACompromise
	case "affiliation-changed":
		return acme.ReasonAffiliationChanged
	case "superseded":
		return acme.ReasonSuperseded
	case "cessation-of-operation":
		return acme.ReasonCessationOfOperation
	case "certificate-hold":
		return acme.ReasonCertificateHold
	case "privilege-withdrawn":
		return acme.ReasonPrivilegeWithdrawn
	case "aa-compromise":
		return acme.ReasonAACompromise
	default:
		return acme.ReasonUnspecified
	}
}

func KnownRevocationReason(reason string) bool {
	switch reason {
	case "unspecified", "key-compromise", "ca-compromise", "affiliation-changed", "superseded", "cessation-of-operation", "certificate-hold", "privilege-withdrawn", "aa-compromise":
		return true
	default:
		return false
	}
}

func readLeafCert(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("read certificate: no CERTIFICATE PEM block in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}
