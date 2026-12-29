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

package deploy

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func TestDeployECHLocalAndPrivateModes(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	mode640 := fs.FileMode(0o640)
	e := &config.ECH{
		Name: "edge",
		Deploys: []*config.ECHDeploy{
			{
				Name:     "nginx",
				Current:  filepath.Join(outDir, "current.ech"),
				Previous: filepath.Join(outDir, "previous.ech"),
				Mode:     &mode640,
			},
			{
				Name:      "pub",
				ConfigB64: filepath.Join(outDir, "ech.b64"),
				JSON:      filepath.Join(outDir, "ech.json"),
			},
		},
	}
	mat := ECHMaterial{
		Current:   []byte("current-pem"),
		Previous:  []byte("previous-pem"),
		ConfigB64: []byte("AQID\n"),
		JSON:      []byte("[{}]\n"),
	}

	var warn bytes.Buffer
	results, err := DeployECH(e, store, mat, &warn)
	if err != nil {
		t.Fatalf("DeployECH: %v", err)
	}
	if len(results) != 2 || !slices.Equal(results[0].Changed, []string{"ech-current", "ech-previous"}) {
		t.Fatalf("results = %+v", results)
	}
	if got, _ := os.ReadFile(filepath.Join(outDir, "current.ech")); string(got) != "current-pem" {
		t.Fatalf("current.ech = %q", got)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(outDir, "current.ech"))
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("current.ech mode = %v, %v", info, err)
		}
		jinfo, err := os.Stat(filepath.Join(outDir, "ech.json"))
		if err != nil || jinfo.Mode().Perm() != 0o600 {
			t.Fatalf("ech.json mode = %v, %v; want 0600", jinfo, err)
		}
	}

	// Second run with identical material is a no-op.
	results, err = DeployECH(e, store, mat, io.Discard)
	if err != nil {
		t.Fatalf("DeployECH second: %v", err)
	}
	if len(results[0].Changed) != 0 || len(results[1].Changed) != 0 {
		t.Fatalf("second run changed: %+v", results)
	}
}

func TestECHRequestRejectsWorldReadablePrivateMode(t *testing.T) {
	mode644 := fs.FileMode(0o644)
	req := Request{
		Cert:   "ech:edge",
		Target: "nginx",
		Files:  []File{{Kind: "ech-current", Path: "/tmp/current.ech", Data: []byte("x")}},
		Mode:   &mode644,
	}
	if err := req.Validate(); err == nil {
		t.Fatal("expected Validate to reject 0644 on ech-current")
	}
}

type stubECHRemote struct {
	failHosts map[string]error
	calls     []string
}

func (s *stubECHRemote) Apply(host *config.Host, req Request, _ io.Writer) (Result, error) {
	s.calls = append(s.calls, host.Name+":"+req.Target)
	if err := s.failHosts[host.Name]; err != nil {
		return Result{Target: req.Target, Host: host.Name}, err
	}
	var changed []string
	for _, f := range req.Files {
		changed = append(changed, f.Kind)
	}
	return Result{Target: req.Target, Host: host.Name, Changed: changed}, nil
}

func (s *stubECHRemote) Check(host *config.Host, req Request, _ io.Writer) (Result, error) {
	return Result{Target: req.Target, Host: host.Name}, nil
}

func TestDeployECHRemoteTracksStateAndFailures(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	e := &config.ECH{
		Name: "edge",
		Deploys: []*config.ECHDeploy{{
			Name:    "nginx",
			Hosts:   []string{"edge1", "edge2"},
			Current: "/etc/nginx/ech/current.ech",
		}},
	}
	hosts := []*config.Host{
		{Name: "edge1", Address: "192.0.2.1"},
		{Name: "edge2", Address: "192.0.2.2"},
	}
	mat := ECHMaterial{Current: []byte("ech-pem-v1")}

	if ECHMaterialDeployed(e, nil, mat) {
		t.Fatal("nil state should not report deployed")
	}

	remote := &stubECHRemote{failHosts: map[string]error{"edge2": errors.New("ssh refused")}}
	results, err := DeployECH(e, store, mat, io.Discard, WithRemote(remote, hosts))
	if err == nil || !strings.Contains(err.Error(), "edge2") {
		t.Fatalf("DeployECH err = %v, want edge2 failure", err)
	}
	if len(results) != 1 || results[0].Host != "edge1" {
		t.Fatalf("results = %+v, want edge1 success", results)
	}
	st, err := store.LoadECHDeployState("edge")
	if err != nil {
		t.Fatal(err)
	}
	if ECHMaterialDeployed(e, st, mat) {
		t.Fatal("ECHMaterialDeployed should be false while edge2 has a recorded failure")
	}
	req := NewECHRequest("edge", e.Deploys[0], mat)
	if unseen := UnseenECHKinds(st, req, "edge1"); len(unseen) != 0 {
		t.Fatalf("edge1 unseen = %v, want empty", unseen)
	}
	if unseen := UnseenECHKinds(st, req, "edge2"); !slices.Equal(unseen, []string{"ech-current"}) {
		t.Fatalf("edge2 unseen = %v, want [ech-current]", unseen)
	}

	// Retry once edge2 recovers: edge1 is skipped from recorded state, edge2 installs.
	remote.failHosts = nil
	remote.calls = nil
	results, err = DeployECH(e, store, mat, io.Discard, WithRemote(remote, hosts))
	if err != nil {
		t.Fatalf("DeployECH retry: %v", err)
	}
	if !slices.Equal(remote.calls, []string{"edge2:nginx"}) {
		t.Fatalf("retry calls = %v, want only edge2:nginx", remote.calls)
	}
	if len(results) != 2 {
		t.Fatalf("retry results = %+v", results)
	}
	st, err = store.LoadECHDeployState("edge")
	if err != nil {
		t.Fatal(err)
	}
	if !ECHMaterialDeployed(e, st, mat) {
		t.Fatal("ECHMaterialDeployed should be true after both hosts succeed")
	}
}
