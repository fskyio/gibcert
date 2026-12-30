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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

type Store struct {
	Root       string
	DeployRoot string
}

func New(root string) *Store {
	return &Store{Root: root}
}

// NewWithDeployState constructs a Store whose deploy tracking state and deploy
// lock live under deployRoot instead of <root>/deploys. An empty deployRoot
// uses the default <root>/deploys location.
func NewWithDeployState(root, deployRoot string) *Store {
	return &Store{Root: root, DeployRoot: deployRoot}
}

func (s *Store) Init() error {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{s.Root, 0o755},
		{filepath.Join(s.Root, "accounts"), 0o700},
		{filepath.Join(s.Root, "cas"), 0o700},
		{filepath.Join(s.Root, "certs"), 0o755},
		{filepath.Join(s.Root, "ech"), 0o755},
	} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return fmt.Errorf("create %s: %w", d.path, err)
		}
	}
	return nil
}

func (s *Store) LockPath() string {
	return filepath.Join(s.Root, "gibcert.lock")
}

func (s *Store) AccountDir(name string) string {
	return filepath.Join(s.Root, "accounts", name)
}

func (s *Store) AccountKeyPath(name string) string {
	return filepath.Join(s.AccountDir(name), "account.key")
}

func (s *Store) AccountKeyNextPath(name string) string {
	return filepath.Join(s.AccountDir(name), "account.key.next")
}

func (s *Store) AccountMetaPath(name string) string {
	return filepath.Join(s.AccountDir(name), "account.json")
}

func (s *Store) CADir(name string) string {
	return filepath.Join(s.Root, "cas", name)
}

type CAPaths struct {
	Dir  string
	Cert string
	Key  string
	Meta string
}

func (s *Store) CAPaths(name string) CAPaths {
	d := s.CADir(name)
	return CAPaths{
		Dir:  d,
		Cert: filepath.Join(d, "ca.pem"),
		Key:  filepath.Join(d, "ca.key"),
		Meta: filepath.Join(d, "ca.json"),
	}
}

func (s *Store) CertDir(name string) string {
	return filepath.Join(s.Root, "certs", name)
}

type CertPaths struct {
	Dir       string
	Cert      string
	Chain     string
	Fullchain string
	// CredentialList holds every certification path of an ACME certificate
	// with its TLS properties, in order of preference. It may not exist; see
	// ReadCredentialList.
	CredentialList string
	Key            string
	KeyNext        string
	Meta           string
}

func (s *Store) CertPaths(name string) CertPaths {
	d := s.CertDir(name)
	return CertPaths{
		Dir:            d,
		Cert:           filepath.Join(d, "cert.pem"),
		Chain:          filepath.Join(d, "chain.pem"),
		Fullchain:      filepath.Join(d, "fullchain.pem"),
		CredentialList: filepath.Join(d, "credential-list.pem"),
		Key:            filepath.Join(d, "privkey.pem"),
		KeyNext:        filepath.Join(d, "privkey-next.pem"),
		Meta:           filepath.Join(d, "meta.json"),
	}
}

type AccountMeta struct {
	URL       string    `json:"url"`
	Email     string    `json:"email"`
	Directory string    `json:"directory"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Store) SaveAccountMeta(name string, meta AccountMeta) error {
	if err := os.MkdirAll(s.AccountDir(name), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.AccountMetaPath(name), b, 0o600)
}

func (s *Store) LoadAccountMeta(name string) (*AccountMeta, error) {
	b, err := os.ReadFile(s.AccountMetaPath(name))
	if err != nil {
		return nil, err
	}
	var m AccountMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

type CertMeta struct {
	Name             string              `json:"name"`
	Account          string              `json:"account"`
	CA               string              `json:"ca,omitempty"`
	IssuerType       string              `json:"issuer_type,omitempty"`
	Directory        string              `json:"directory"`
	Names            []string            `json:"names"`
	SerialNumber     string              `json:"serial_number"`
	NotBefore        time.Time           `json:"not_before"`
	NotAfter         time.Time           `json:"not_after"`
	IssuedAt         time.Time           `json:"issued_at"`
	RevokedAt        *time.Time          `json:"revoked_at,omitempty"`
	RevocationReason string              `json:"revocation_reason,omitempty"`
	RetireKey        bool                `json:"retire_key,omitempty"` // see KeyRetired
	Deploys          []CertDeployMeta    `json:"deploys,omitempty"`
	DeployFailures   []CertDeployFailure `json:"deploy_failures,omitempty"`
	TLSA             *CertTLSAMeta       `json:"tlsa,omitempty"`
	ARI              *CertARI            `json:"ari,omitempty"`
	// OptionalAlternates lists the chains the CA offered for this certificate
	// that are not in the credential list yet.
	OptionalAlternates []CertOptionalAlternate `json:"optional_alternates,omitempty"`

	// The settings below were in effect when the certificate was issued. They
	// are unset for imported certificates and those issued by older versions,
	// which are not replaced on a guess that something has changed.

	// Profile is the ACME profile that was requested, empty for none and nil
	// if not known.
	Profile *string `json:"profile,omitempty"`
	// CertificateURL is where the CA offers the certificate and links to its
	// alternate chains. ChainURL is where the stored chain is from; it is the
	// same URL for the default chain.
	CertificateURL string `json:"certificate_url,omitempty"`
	ChainURL       string `json:"chain_url,omitempty"`
	// ValidForSeconds is the validity a local CA was asked for. The leaf has a
	// shorter one if the CA certificate expires earlier.
	ValidForSeconds int64 `json:"valid_for_seconds,omitempty"`
}

// Revoked reports whether m, which may be nil, records the revocation of the
// certificate with the given serial number. Without a serial number it is taken
// to be about whichever certificate is stored.
func (m *CertMeta) Revoked(serial string) bool {
	return m != nil && m.RevokedAt != nil && (m.SerialNumber == "" || m.SerialNumber == serial)
}

// KeyRetired reports whether the replacement of the revoked certificate that m
// describes must not use its key again. That is the case after a revocation for
// key compromise, and after one that was signed with the key itself: CAs take
// that for a compromise too, whatever reason was given, and block the key.
func (m *CertMeta) KeyRetired() bool {
	return m.RevokedAt != nil && (m.RetireKey || m.RevocationReason == "key-compromise")
}

// CertOptionalAlternate is a certificate chain the CA makes available some time
// after issuance (draft-ietf-plants-merkle-tree-certs-09 section 9.1).
type CertOptionalAlternate struct {
	URL string `json:"url"`
	// RetryAfter is when the CA asked to be contacted again. It is nil if the
	// CA did not say, or was not asked yet.
	RetryAfter *time.Time `json:"retry_after,omitempty"`
}

// Ready reports whether the chain may be requested at the given time.
func (a CertOptionalAlternate) Ready(now time.Time) bool {
	return a.RetryAfter == nil || !now.Before(*a.RetryAfter)
}

// CertARI is the cached ACME Renewal Information (RFC 9773) for a certificate.
// It is refreshed best-effort during `gibcert renew` and read by the renewal
// decision so the suggested window can pull renewal earlier than the static
// before-expiry window. Serial ties the cached info to a specific issued leaf;
// it is ignored once the certificate is reissued.
type CertARI struct {
	Serial         string     `json:"serial"`
	WindowStart    time.Time  `json:"window_start"`
	WindowEnd      time.Time  `json:"window_end"`
	SelectedTime   time.Time  `json:"selected_time"`
	RetryAfter     *time.Time `json:"retry_after,omitempty"`
	ExplanationURL string     `json:"explanation_url,omitempty"`
	FetchedAt      time.Time  `json:"fetched_at"`
}

type CertDeployMeta struct {
	Target string `json:"target"`
	// Host names the remote host the material was installed on. Empty means
	// this machine.
	Host   string    `json:"host,omitempty"`
	Kind   string    `json:"kind"`
	Path   string    `json:"path"`
	SHA256 string    `json:"sha256"`
	At     time.Time `json:"at"`
	// Owner, Group, and Mode are the attributes the deploy target requested
	// when the material was installed; empty means not managed. They are only
	// consulted for remote hosts, which are not inspected before a deploy.
	Owner string       `json:"owner,omitempty"`
	Group string       `json:"group,omitempty"`
	Mode  *os.FileMode `json:"mode,omitempty"`
}

// CertDeployFailure records that the latest deploy attempt of a target on a
// remote host failed, so status can report it until a later attempt succeeds.
// Since is the time of the first failure in the current streak and At the time
// of the latest attempt.
type CertDeployFailure struct {
	Target string    `json:"target"`
	Host   string    `json:"host"`
	Since  time.Time `json:"since"`
	At     time.Time `json:"at"`
	Error  string    `json:"error"`
}

type CertTLSAMeta struct {
	Usage           int          `json:"usage"`
	Selector        int          `json:"selector"`
	MatchingType    int          `json:"matching_type"`
	TTL             int          `json:"ttl"`
	Ports           []TLSAPort   `json:"ports"`
	CurrentValue    string       `json:"current_value"`
	NextValue       string       `json:"next_value,omitempty"`
	NextPublishedAt time.Time    `json:"next_published_at,omitempty"`
	Published       []TLSARecord `json:"published,omitempty"`
}

type TLSAPort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// TLSARecord records a TLSA record that gibcert has published. Used to detect
// drift and clean up records that were published in earlier runs.
type TLSARecord struct {
	Owner string `json:"owner"`
	RData string `json:"rdata"`
	// Provider names the DNS provider that published the record. It is empty
	// in metadata written before certificates could use several providers.
	Provider string `json:"provider,omitempty"`
}

// SaveCertMeta replaces the metadata of a certificate whose material does not
// change; CommitCert stores both together.
func (s *Store) SaveCertMeta(name string, meta CertMeta) error {
	if s.CertUpdatePending(name) {
		// Finishing the update would overwrite what is saved now.
		return fmt.Errorf("an interrupted update of certificate %s is not finished", name)
	}
	if err := os.MkdirAll(s.CertDir(name), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.CertPaths(name).Meta, b, 0o600)
}

func (s *Store) LoadCertMeta(name string) (*CertMeta, error) {
	b, err := os.ReadFile(s.CertPaths(name).Meta)
	if err != nil {
		return nil, err
	}
	var m CertMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Store) ListCertNames() ([]string, error) {
	return s.listDirs("certs")
}

func (s *Store) ListAccountNames() ([]string, error) {
	return s.listDirs("accounts")
}

func (s *Store) ListCANames() ([]string, error) {
	return s.listDirs("cas")
}

// listDirs returns the names of the real directories directly under the named
// state subdirectory, sorted. Symlinks are skipped so a listing never leads
// outside the state directory.
func (s *Store) listDirs(sub string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.Root, sub))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

func (s *Store) DeleteCert(name string) error {
	err := os.RemoveAll(s.CertDir(name))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return errors.Join(err, s.DeleteCertDeployState(name))
}

// DeleteAccount removes the local state of an ACME account, including its key.
// It does not contact the CA.
func (s *Store) DeleteAccount(name string) error {
	return os.RemoveAll(s.AccountDir(name))
}

// DeleteCA removes the local state of a local CA, including its key.
func (s *Store) DeleteCA(name string) error {
	return os.RemoveAll(s.CADir(name))
}

var (
	accountKeyArchiveRE = regexp.MustCompile(`^account-\d{8}T\d{6}Z\.key$`)
	privKeyArchiveRE    = regexp.MustCompile(`^privkey-\d{8}T\d{6}Z\.pem$`)
)

// ListAccountKeyArchives returns the file names of the archived account keys
// of an account, oldest first. Only regular files named like the output of
// ArchiveAccountKey are listed.
func (s *Store) ListAccountKeyArchives(name string) ([]string, error) {
	entries, err := os.ReadDir(s.AccountDir(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.Type().IsRegular() && accountKeyArchiveRE.MatchString(e.Name()) {
			files = append(files, e.Name())
		}
	}
	return files, nil
}

// RemoveAccountKeyArchive deletes one archived account key of an account.
func (s *Store) RemoveAccountKeyArchive(account, file string) error {
	if !accountKeyArchiveRE.MatchString(file) {
		return fmt.Errorf("%q is not an account key archive", file)
	}
	err := os.Remove(filepath.Join(s.AccountDir(account), file))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:])
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return renameSync(tmpName, path)
}

// renameSync renames oldPath to newPath and flushes the directory entry, so the
// rename survives a power loss. Not every platform and filesystem can sync a
// directory, and the rename itself has succeeded by then, so that part is best
// effort.
func renameSync(oldPath, newPath string) error {
	if err := os.Rename(oldPath, newPath); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(newPath)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomic(path, data, mode)
}

func ArchivePrivateKey(path string, at time.Time) (string, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	archive := filepath.Join(filepath.Dir(path), "privkey-"+at.UTC().Format("20060102T150405Z")+".pem")
	if err := writeFileAtomic(archive, b, 0o600); err != nil {
		return "", false, err
	}
	return archive, true, nil
}

func ArchiveAccountKey(path string, at time.Time) (string, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	archive := filepath.Join(filepath.Dir(path), "account-"+at.UTC().Format("20060102T150405Z")+".key")
	if err := writeFileAtomic(archive, b, 0o600); err != nil {
		return "", false, err
	}
	return archive, true, nil
}

// PromoteNextAccountKey makes the staged account key the live one, archiving
// the previous live key first. It can be repeated if it fails halfway: the
// staged key stays in place until it replaces the live one.
func (s *Store) PromoteNextAccountKey(name string, at time.Time) (archived string, err error) {
	keyPath := s.AccountKeyPath(name)
	archived, _, err = ArchiveAccountKey(keyPath, at)
	if err != nil {
		return "", fmt.Errorf("archive previous account key: %w", err)
	}
	if err := renameSync(s.AccountKeyNextPath(name), keyPath); err != nil {
		return archived, fmt.Errorf("promote staged account key: %w", err)
	}
	return archived, nil
}

func PrunePrivateKeyArchives(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	keepBase := filepath.Base(keep)
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || name == keepBase || !privKeyArchiveRE.MatchString(name) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
