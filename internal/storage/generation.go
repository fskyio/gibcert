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

package storage

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Material is the canonical PEM material of one certificate. Chain is empty if
// the CA sent none.
type Material struct {
	Cert           []byte
	Chain          []byte
	Fullchain      []byte
	CredentialList []byte
	Key            []byte
}

// ErrMaterialMismatch reports certificate files that are not from the same
// issuance.
var ErrMaterialMismatch = errors.New("stored certificate files do not belong together")

// Check reports an ErrMaterialMismatch unless all of m is for the certificate
// in m.Cert.
func (m Material) Check() error {
	mismatch := func(what string) error { return fmt.Errorf("%w: %s", ErrMaterialMismatch, what) }

	leaf, err := m.Leaf()
	if err != nil {
		return mismatch(err.Error())
	}
	leafDER := leaf.Raw
	key, err := parseKey(m.Key, "privkey.pem")
	if err != nil {
		return mismatch(err.Error())
	}
	if !KeyMatchesCert(key, leaf) {
		return mismatch("privkey.pem is not the key of cert.pem")
	}
	fullchain, ok := decodeChain(m.Fullchain)
	if !ok {
		return mismatch("invalid PEM in fullchain.pem")
	}
	if len(fullchain) == 0 || !bytes.Equal(fullchain[0], leafDER) {
		return mismatch("fullchain.pem does not start with cert.pem")
	}
	chain, ok := decodeChain(m.Chain)
	if !ok || !slices.EqualFunc(chain, fullchain[1:], bytes.Equal) {
		return mismatch("chain.pem does not match the issuers in fullchain.pem")
	}
	for i, der := range chain {
		if _, err := x509.ParseCertificate(der); err != nil {
			return mismatch(fmt.Sprintf("parse chain.pem certificate %d: %v", i+1, err))
		}
		if containsDER(chain[:i], der) {
			return mismatch("chain.pem repeats an issuer")
		}
	}
	// Optional alternates come before the issued chain and have other leaves.
	if len(m.CredentialList) > 0 && !containsDER(DecodeCerts(m.CredentialList), leafDER) {
		return mismatch("credential-list.pem does not contain cert.pem")
	}
	return nil
}

// Unlike a credential list, a chain must consist entirely of certificate
// blocks. pem.Decode can skip malformed blocks before a valid one.
func decodeChain(data []byte) ([][]byte, bool) {
	var chain [][]byte
	begin := []byte("-----BEGIN CERTIFICATE-----")
	data = bytes.TrimSpace(data)
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(data, begin) ||
			bytes.Count(data[:len(data)-len(rest)], begin) != 1 {
			return nil, false
		}
		chain = append(chain, block.Bytes)
		data = bytes.TrimSpace(rest)
	}
	return chain, true
}

// Leaf parses m.Cert.
func (m Material) Leaf() (*x509.Certificate, error) {
	certs := DecodeCerts(m.Cert)
	if len(certs) == 0 {
		return nil, errors.New("cert.pem has no certificate")
	}
	leaf, err := x509.ParseCertificate(certs[0])
	if err != nil {
		return nil, fmt.Errorf("parse cert.pem: %w", err)
	}
	return leaf, nil
}

func containsDER(ders [][]byte, der []byte) bool {
	return slices.ContainsFunc(ders, func(d []byte) bool { return bytes.Equal(d, der) })
}

// KeyMatchesCert reports whether key is the private key of cert.
func KeyMatchesCert(key crypto.Signer, cert *x509.Certificate) bool {
	return samePublicKey(cert.PublicKey, key.Public())
}

func samePublicKey(a, b crypto.PublicKey) bool {
	key, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && key.Equal(b)
}

// ReadCertMaterial reads the canonical material of a certificate and checks
// that it belongs together. It needs no lock: while CommitCert replaces the
// files it returns the old material, the new material, or ErrMaterialMismatch.
func (s *Store) ReadCertMaterial(name string) (Material, error) {
	paths := s.CertPaths(name)
	metaBefore, err := readIfExists(paths.Meta)
	if err != nil {
		return Material{}, fmt.Errorf("read certificate metadata: %w", err)
	}
	var m Material
	if m.Cert, err = os.ReadFile(paths.Cert); err != nil {
		return Material{}, fmt.Errorf("read canonical cert: %w", err)
	}
	if m.Chain, err = readIfExists(paths.Chain); err != nil {
		return Material{}, fmt.Errorf("read canonical chain: %w", err)
	}
	if m.Fullchain, err = os.ReadFile(paths.Fullchain); err != nil {
		return Material{}, fmt.Errorf("read canonical fullchain: %w", err)
	}
	if m.CredentialList, err = ReadCredentialList(paths); err != nil {
		return Material{}, fmt.Errorf("read canonical credential list: %w", err)
	}
	if m.Key, err = os.ReadFile(paths.Key); err != nil {
		return Material{}, fmt.Errorf("read canonical privkey: %w", err)
	}
	// An update that overlapped with the reads is either still pending, or it
	// has replaced the metadata, which it does last.
	pending := s.CertUpdatePending(name)
	metaAfter, err := readIfExists(paths.Meta)
	if err != nil {
		return Material{}, fmt.Errorf("read certificate metadata: %w", err)
	}
	if pending || !bytes.Equal(metaBefore, metaAfter) {
		return Material{}, fmt.Errorf("%w: an update is not finished", ErrMaterialMismatch)
	}
	if err := m.Check(); err != nil {
		return Material{}, err
	}
	return m, nil
}

// readIfExists returns nil for a file that does not exist.
func readIfExists(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// CertGeneration is everything one issuance or import stores. Chain and
// CredentialList may be empty, which removes those of the previous generation.
type CertGeneration struct {
	Material
	Meta CertMeta
}

const (
	stagingDir = ".staging" // a generation being written; void
	pendingDir = ".pending" // a committed generation being moved into place
)

func (s *Store) pendingPath(name string) string {
	return filepath.Join(s.CertDir(name), pendingDir)
}

// CommitCert replaces the stored material and metadata of a certificate. The
// generation is first written to a directory of its own. Renaming that
// directory commits it: until then the previous generation is untouched, and
// from then on RecoverCert can finish the replacement after any interruption.
// A replaced key is archived, and the staged next key is removed if it is the
// one that became live. The caller holds the state lock.
func (s *Store) CommitCert(name string, g CertGeneration, at time.Time) (archivedKey string, err error) {
	if err := g.Check(); err != nil {
		return "", err
	}
	meta, err := json.MarshalIndent(g.Meta, "", "  ")
	if err != nil {
		return "", err
	}
	if err := s.RecoverCert(name); err != nil {
		return "", err
	}

	paths := s.CertPaths(name)
	staging := filepath.Join(paths.Dir, stagingDir)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return "", err
	}
	defer os.RemoveAll(staging)
	for _, f := range []struct {
		dst  string
		data []byte
		mode os.FileMode
	}{
		{paths.Key, g.Key, 0o600},
		{paths.Cert, g.Cert, 0o644},
		{paths.Chain, g.Chain, 0o644},
		{paths.Fullchain, g.Fullchain, 0o644},
		{paths.CredentialList, g.CredentialList, 0o644},
		{paths.Meta, meta, 0o600},
	} {
		if err := writeFileAtomic(filepath.Join(staging, filepath.Base(f.dst)), f.data, f.mode); err != nil {
			return "", err
		}
	}
	live, err := readIfExists(paths.Key)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(live, g.Key) {
		if archivedKey, _, err = ArchivePrivateKey(paths.Key, at); err != nil {
			return "", fmt.Errorf("archive previous privkey: %w", err)
		}
	}
	if err := renameSync(staging, s.pendingPath(name)); err != nil {
		return "", err
	}
	return archivedKey, s.RecoverCert(name)
}

// RecoverCert moves a committed generation into place and discards one that was
// interrupted before its commit. It can be repeated until it succeeds, and does
// nothing if CommitCert was not interrupted. The caller holds the state lock.
func (s *Store) RecoverCert(name string) error {
	paths := s.CertPaths(name)
	if err := os.RemoveAll(filepath.Join(paths.Dir, stagingDir)); err != nil {
		return err
	}
	pending := s.pendingPath(name)
	if !s.CertUpdatePending(name) {
		return nil
	}
	// ReadCertMaterial relies on the metadata being last.
	for _, dst := range []string{paths.Key, paths.Cert, paths.Chain, paths.Fullchain, paths.CredentialList, paths.Meta} {
		if err := installPending(filepath.Join(pending, filepath.Base(dst)), dst); err != nil {
			return fmt.Errorf("finish interrupted update of certificate %s: %w", name, err)
		}
	}
	if next, err := ReadKey(paths.KeyNext); err == nil {
		live, err := ReadKey(paths.Key)
		if err != nil {
			return fmt.Errorf("read canonical privkey: %w", err)
		}
		if samePublicKey(next.Public(), live.Public()) {
			if err := os.Remove(paths.KeyNext); err != nil {
				return fmt.Errorf("remove promoted next key: %w", err)
			}
		}
	}
	return os.Remove(pending)
}

// installPending moves one file of a committed generation into place, unless an
// earlier attempt already did. An empty file stands for one the generation does
// not have.
func installPending(src, dst string) error {
	info, err := os.Stat(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Size() > 0 {
		return renameSync(src, dst)
	}
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(src)
}

// CertUpdatePending reports whether a committed generation of a certificate is
// still waiting for RecoverCert.
func (s *Store) CertUpdatePending(name string) bool {
	_, err := os.Lstat(s.pendingPath(name))
	return err == nil
}

// RecoverCerts runs RecoverCert for every stored certificate. Failures do not
// keep it from trying the others. The caller holds the state lock.
func (s *Store) RecoverCerts() error {
	names, err := s.ListCertNames()
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		errs = append(errs, s.RecoverCert(name))
	}
	return errors.Join(errs...)
}
