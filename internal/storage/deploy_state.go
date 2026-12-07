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
)

// DeployState holds the deployment records and remote failure streak for one
// certificate or ECH block. Storing it separately from issuer metadata lets a
// deployer process run with read-only access to the issuer state directory.
type DeployState struct {
	Deploys  []CertDeployMeta    `json:"deploys,omitempty"`
	Failures []CertDeployFailure `json:"failures,omitempty"`
}

// DeployDir returns the root directory for deploy tracking state and the
// deploy lock. When Store.DeployRoot is empty it defaults to <Root>/deploys.
func (s *Store) DeployDir() string {
	if s.DeployRoot != "" {
		return s.DeployRoot
	}
	return filepath.Join(s.Root, "deploys")
}

// DeployLockPath returns the lock file used by deployment operations.
func (s *Store) DeployLockPath() string {
	return filepath.Join(s.DeployDir(), "deploy.lock")
}

// InitDeployState creates the deploy state directory hierarchy without writing
// to the issuer state root.
func (s *Store) InitDeployState() error {
	for _, d := range []string{
		s.DeployDir(),
		filepath.Join(s.DeployDir(), "certs"),
		filepath.Join(s.DeployDir(), "ech"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}
	return nil
}

func (s *Store) CertDeployStatePath(name string) string {
	return filepath.Join(s.DeployDir(), "certs", name+".json")
}

func (s *Store) ECHDeployStatePath(name string) string {
	return filepath.Join(s.DeployDir(), "ech", name+".json")
}

// LoadCertDeployState loads deployment records and failure streaks for cert
// name. If no separate deploy state file exists yet, it falls back to any
// legacy records stored inside certs/<name>/meta.json.
func (s *Store) LoadCertDeployState(name string) (*DeployState, error) {
	st, err := loadDeployStateFile(s.CertDeployStatePath(name))
	if err == nil {
		return st, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	meta, merr := s.LoadCertMeta(name)
	if merr == nil && meta != nil && (len(meta.Deploys) > 0 || len(meta.DeployFailures) > 0) {
		return &DeployState{
			Deploys:  append([]CertDeployMeta(nil), meta.Deploys...),
			Failures: append([]CertDeployFailure(nil), meta.DeployFailures...),
		}, nil
	}
	return &DeployState{}, nil
}

// SaveCertDeployState writes the deploy state for cert name atomically.
func (s *Store) SaveCertDeployState(name string, st DeployState) error {
	return saveDeployStateFile(s.CertDeployStatePath(name), st)
}

// DeleteCertDeployState removes the deploy state file for cert name if present.
func (s *Store) DeleteCertDeployState(name string) error {
	err := os.Remove(s.CertDeployStatePath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RenameCertDeployState renames the separate deploy state file for a renamed
// certificate if one exists.
func (s *Store) RenameCertDeployState(oldName, newName string) error {
	oldPath := s.CertDeployStatePath(oldName)
	if _, err := os.Stat(oldPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	newPath := s.CertDeployStatePath(newName)
	if err := os.MkdirAll(filepath.Dir(newPath), 0o755); err != nil {
		return err
	}
	return os.Rename(oldPath, newPath)
}

// LoadECHDeployState loads deployment records and failure streaks for ECH
// block name, falling back to legacy records in ech/<name>/meta.json.
func (s *Store) LoadECHDeployState(name string) (*DeployState, error) {
	st, err := loadDeployStateFile(s.ECHDeployStatePath(name))
	if err == nil {
		return st, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	meta, merr := s.LoadECHMeta(name)
	if merr == nil && meta != nil && (len(meta.Deploys) > 0 || len(meta.DeployFailures) > 0) {
		return &DeployState{
			Deploys:  append([]CertDeployMeta(nil), meta.Deploys...),
			Failures: append([]CertDeployFailure(nil), meta.DeployFailures...),
		}, nil
	}
	return &DeployState{}, nil
}

// SaveECHDeployState writes the deploy state for ECH block name atomically.
func (s *Store) SaveECHDeployState(name string, st DeployState) error {
	return saveDeployStateFile(s.ECHDeployStatePath(name), st)
}

// DeleteECHDeployState removes the deploy state file for ECH block name if present.
func (s *Store) DeleteECHDeployState(name string) error {
	err := os.Remove(s.ECHDeployStatePath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func loadDeployStateFile(path string) (*DeployState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st DeployState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func saveDeployStateFile(path string, st DeployState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	// Deploy tracking state contains only paths, SHA-256 digests, timestamps,
	// and error strings (no private keys or secrets). Mode 0644 lets a
	// privilege-separated issuer process read deploy state written by a
	// separate deployer account (for example, ECH deploy-before-DNS checks).
	return writeFileAtomic(path, b, 0o644)
}
