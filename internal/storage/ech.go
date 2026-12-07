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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ECHPaths holds the canonical state paths for one configured ECH block.
type ECHPaths struct {
	Dir     string
	KeysDir string
	Meta    string
}

func (s *Store) ECHDir(name string) string {
	return filepath.Join(s.Root, "ech", name)
}

func (s *Store) ECHPaths(name string) ECHPaths {
	d := s.ECHDir(name)
	return ECHPaths{
		Dir:     d,
		KeysDir: filepath.Join(d, "keys"),
		Meta:    filepath.Join(d, "meta.json"),
	}
}

func (s *Store) ECHKeyPath(name, keyID string) string {
	return filepath.Join(s.ECHPaths(name).KeysDir, keyID+".key")
}

func (s *Store) ECHConfigPath(name, keyID string) string {
	return filepath.Join(s.ECHPaths(name).KeysDir, keyID+".echconfig")
}

func (s *Store) ListECHNames() ([]string, error) {
	return s.listDirs("ech")
}

func (s *Store) DeleteECH(name string) error {
	err := os.RemoveAll(s.ECHDir(name))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return errors.Join(err, s.DeleteECHDeployState(name))
}

// ECHKeyRecord tracks one ECH keypair stored under ech/<name>/keys/.
type ECHKeyRecord struct {
	ID            string    `json:"id"`
	ConfigID      uint8     `json:"config_id"`
	KEM           string    `json:"kem"`
	KEMID         uint16    `json:"kem_id"`
	PublicName    string    `json:"public_name"`
	MaxNameLength uint8     `json:"max_name_length"`
	CipherSuites  []string  `json:"cipher_suites"`
	CreatedAt     time.Time `json:"created_at"`
	PublishedAt   time.Time `json:"published_at,omitempty"`
	RetireAfter   time.Time `json:"retire_after,omitempty"`
	ConfigListB64 string    `json:"config_list_b64"`
}

// ECHDNSRecord records one HTTPS or SVCB record published by gibcert.
type ECHDNSRecord struct {
	Owner        string `json:"owner"`
	Type         string `json:"type"`
	Mode         string `json:"mode"`
	RData        string `json:"rdata"`
	TTL          int    `json:"ttl"`
	RequestedTTL int    `json:"requested_ttl,omitempty"`
}

// ECHDNSMeta tracks the last published DNS state for one ech dns block.
type ECHDNSMeta struct {
	Target        string         `json:"target"`
	Provider      string         `json:"provider"`
	Mode          string         `json:"mode"`
	Type          string         `json:"type"`
	ConfigListB64 string         `json:"config_list_b64"`
	PublishedAt   time.Time      `json:"published_at,omitempty"`
	Published     []ECHDNSRecord `json:"published,omitempty"`
}

// ECHMeta is the persisted metadata of one ECH block in ech/<name>/meta.json.
type ECHMeta struct {
	Name                string              `json:"name"`
	Staged              *ECHKeyRecord       `json:"staged,omitempty"`
	StagedPurgeRetiring bool                `json:"staged_purge_retiring,omitempty"`
	Active              *ECHKeyRecord       `json:"active,omitempty"`
	Retiring            *ECHKeyRecord       `json:"retiring,omitempty"`
	Standby             *ECHKeyRecord       `json:"standby,omitempty"`
	DNS                 []ECHDNSMeta        `json:"dns,omitempty"`
	Deploys             []CertDeployMeta    `json:"deploys,omitempty"`
	DeployFailures      []CertDeployFailure `json:"deploy_failures,omitempty"`
}

func (s *Store) SaveECHMeta(name string, meta ECHMeta) error {
	if err := os.MkdirAll(s.ECHDir(name), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.ECHPaths(name).Meta, b, 0o600)
}

func (s *Store) LoadECHMeta(name string) (*ECHMeta, error) {
	b, err := os.ReadFile(s.ECHPaths(name).Meta)
	if err != nil {
		return nil, err
	}
	var m ECHMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// WriteECHKeyFiles writes one ECH keypair atomically under ech/<name>/keys/.
func (s *Store) WriteECHKeyFiles(name, keyID string, privKey, cfgBytes []byte) error {
	if err := validateECHKeyID(keyID); err != nil {
		return err
	}
	paths := s.ECHPaths(name)
	if err := os.MkdirAll(paths.KeysDir, 0o700); err != nil {
		return fmt.Errorf("create ech keys dir: %w", err)
	}
	if err := writeFileAtomic(s.ECHKeyPath(name, keyID), privKey, 0o600); err != nil {
		return fmt.Errorf("write ech private key: %w", err)
	}
	if err := writeFileAtomic(s.ECHConfigPath(name, keyID), cfgBytes, 0o644); err != nil {
		return fmt.Errorf("write ech config: %w", err)
	}
	return nil
}

// ReadECHKeyFiles reads the stored raw HPKE private key and ECHConfig bytes.
func (s *Store) ReadECHKeyFiles(name, keyID string) (privKey, cfgBytes []byte, err error) {
	if err := validateECHKeyID(keyID); err != nil {
		return nil, nil, err
	}
	privKey, err = os.ReadFile(s.ECHKeyPath(name, keyID))
	if err != nil {
		return nil, nil, err
	}
	cfgBytes, err = os.ReadFile(s.ECHConfigPath(name, keyID))
	if err != nil {
		return nil, nil, err
	}
	return privKey, cfgBytes, nil
}

// DeleteECHKeyFiles deletes both the private key and config files of a retired
// ECH key. Expired ECH keys are deleted rather than archived to preserve
// forward secrecy.
func (s *Store) DeleteECHKeyFiles(name, keyID string) error {
	if err := validateECHKeyID(keyID); err != nil {
		return err
	}
	var errs []error
	for _, p := range []string{s.ECHKeyPath(name, keyID), s.ECHConfigPath(name, keyID)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func validateECHKeyID(id string) error {
	if id == "" || id == "." || id == ".." || filepath.Base(id) != id {
		return fmt.Errorf("invalid ech key id %q", id)
	}
	return nil
}
