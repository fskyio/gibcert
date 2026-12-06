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
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeployStateSeparateRootAndLegacyFallback(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "state")
	deployRoot := filepath.Join(t.TempDir(), "deploys")
	store := NewWithDeployState(stateRoot, deployRoot)
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if err := store.InitDeployState(); err != nil {
		t.Fatal(err)
	}
	if got := store.DeployLockPath(); got != filepath.Join(deployRoot, "deploy.lock") {
		t.Fatalf("DeployLockPath = %q", got)
	}

	// Legacy fallback from certs/<name>/meta.json when no separate file exists.
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := store.SaveCertMeta("example.com", CertMeta{
		Name:    "example.com",
		Deploys: []CertDeployMeta{{Target: "web", Kind: "fullchain", Path: "/etc/tls/fc.pem", SHA256: "abc", At: now}},
	}); err != nil {
		t.Fatal(err)
	}
	st, err := store.LoadCertDeployState("example.com")
	if err != nil || len(st.Deploys) != 1 || st.Deploys[0].SHA256 != "abc" {
		t.Fatalf("legacy cert deploy state = %+v, %v", st, err)
	}

	// Saving separate deploy state takes precedence over legacy meta.json.
	if err := store.SaveCertDeployState("example.com", DeployState{
		Deploys: []CertDeployMeta{{Target: "web", Kind: "fullchain", Path: "/etc/tls/fc.pem", SHA256: "def", At: now}},
	}); err != nil {
		t.Fatal(err)
	}
	st, err = store.LoadCertDeployState("example.com")
	if err != nil || len(st.Deploys) != 1 || st.Deploys[0].SHA256 != "def" {
		t.Fatalf("separate cert deploy state = %+v, %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(deployRoot, "certs", "example.com.json")); err != nil {
		t.Fatalf("separate cert deploy file missing: %v", err)
	}

	// Rename moves the separate deploy state file.
	if err := store.RenameCertDeployState("example.com", "renamed.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(deployRoot, "certs", "example.com.json")); !os.IsNotExist(err) {
		t.Fatalf("old deploy state still exists: %v", err)
	}
	st, err = store.LoadCertDeployState("renamed.example")
	if err != nil || len(st.Deploys) != 1 || st.Deploys[0].SHA256 != "def" {
		t.Fatalf("renamed deploy state = %+v, %v", st, err)
	}

	// ECH legacy fallback + separate save + delete.
	if err := store.SaveECHMeta("edge", ECHMeta{
		Name:           "edge",
		DeployFailures: []CertDeployFailure{{Target: "nginx", Host: "web1", Since: now, At: now, Error: "down"}},
	}); err != nil {
		t.Fatal(err)
	}
	est, err := store.LoadECHDeployState("edge")
	if err != nil || len(est.Failures) != 1 || est.Failures[0].Host != "web1" {
		t.Fatalf("legacy ech deploy state = %+v, %v", est, err)
	}
	if err := store.SaveECHDeployState("edge", DeployState{}); err != nil {
		t.Fatal(err)
	}
	est, err = store.LoadECHDeployState("edge")
	if err != nil || len(est.Failures) != 0 {
		t.Fatalf("cleared ech deploy state = %+v, %v", est, err)
	}
	if err := store.DeleteECH("edge"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(deployRoot, "ech", "edge.json")); !os.IsNotExist(err) {
		t.Fatalf("ech deploy state survived DeleteECH: %v", err)
	}
}
