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

//go:build !windows && !plan9

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/paths"
)

func TestMockGibDNSHelper(t *testing.T) {
	if os.Getenv("GIBCERT_TEST_GIBDNS_HELPER") != "1" {
		t.Skip("helper process")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(1)
	}
	var req struct {
		Version string          `json:"version"`
		ID      string          `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		os.Exit(1)
	}
	var result any
	switch req.Method {
	case "capabilities":
		result = map[string]any{
			"provider":     map[string]any{"name": "mock", "version": "1.0"},
			"methods":      []string{"capabilities", "rrset.get", "rrset.patch", "rrset.replace", "rrset.batch"},
			"record_types": []string{"HTTPS", "SVCB"},
			"features": map[string]any{
				"zone_discovery":        true,
				"concurrent_safe_patch": true,
				"preconditions": map[string]any{
					"rrset.patch":   map[string]any{"if_revision": "atomic", "if_absent": "atomic"},
					"rrset.replace": map[string]any{"if_revision": "atomic", "if_absent": "atomic"},
				},
				"batch": map[string]any{"atomic": true},
			},
			"constraints": map[string]any{"maximum_batch_ops": 16},
		}
	case "rrset.replace":
		if logPath := os.Getenv("GIBCERT_TEST_ORDER_LOG"); logPath != "" {
			f, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if f != nil {
				_, _ = f.WriteString("dns\n")
				_ = f.Close()
			}
		}
		var p struct {
			RRSet map[string]any `json:"rrset"`
		}
		_ = json.Unmarshal(req.Params, &p)
		result = map[string]any{
			"changed":  true,
			"exists":   true,
			"zone":     "example.com.",
			"revision": "rev-1",
			"rrset":    p.RRSet,
		}
	case "rrset.batch":
		if logPath := os.Getenv("GIBCERT_TEST_ORDER_LOG"); logPath != "" {
			f, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if f != nil {
				_, _ = f.WriteString("dns\n")
				_ = f.Close()
			}
		}
		var p struct {
			Ops []struct {
				Params struct {
					RRSet map[string]any `json:"rrset"`
				} `json:"params"`
			} `json:"ops"`
		}
		_ = json.Unmarshal(req.Params, &p)
		results := make([]any, 0, len(p.Ops))
		for _, op := range p.Ops {
			results = append(results, map[string]any{
				"changed":  true,
				"exists":   true,
				"zone":     "example.com.",
				"revision": "rev-1",
				"rrset":    op.Params.RRSet,
			})
		}
		result = map[string]any{
			"changed": true,
			"zone":    "example.com.",
			"results": results,
		}
	default:
		os.Exit(1)
	}
	resp := map[string]any{
		"version": req.Version,
		"id":      req.ID,
		"ok":      true,
		"result":  result,
	}
	_ = json.NewEncoder(os.Stdout).Encode(resp)
	os.Exit(0)
}

func TestECHHostTestAndRemoteDeployOverSSH(t *testing.T) {
	useFakeSSH(t)
	dir := t.TempDir()
	dest := t.TempDir()
	cfg := fmt.Sprintf(`
host web1 {
  address web1.example
  user gibdeploy
}
ech edge {
  public-name public.example.com
  deploy nginx {
    host web1
    current %s/current.ech
    previous %s/previous.ech
    config-b64 %s/echconfig.b64
    mode 0640
  }
}
`, dest, dest, dest)
	cfgPath := filepath.Join(dir, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: cfgPath, State: filepath.Join(dir, "state")}

	// Before ECH keys exist, host test checks permissions with placeholder note.
	out, errOut, code := captureCommand(t, func() int { return cmdHost(p, []string{"test"}) })
	if code != 0 || !strings.Contains(out, "ech/edge/nginx: ok (permissions only; ECH key not generated yet)") {
		t.Fatalf("host test before reconcile got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Reconcile generates keys and installs them over SSH via protocol v2.
	out, errOut, code = captureCommand(t, func() int { return cmdECH(p, []string{"reconcile", "--all"}) })
	if code != 0 || !strings.Contains(out, "nginx@web1: updated") {
		t.Fatalf("ech reconcile got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	for _, f := range []string{"current.ech", "previous.ech", "echconfig.b64"} {
		fi, err := os.Stat(filepath.Join(dest, f))
		if err != nil {
			t.Fatalf("remote file %s missing: %v", f, err)
		}
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("remote file %s mode = %#o, want 0640", f, fi.Mode().Perm())
		}
	}

	// Host test now uses real canonical ECH material without placeholder note.
	out, errOut, code = captureCommand(t, func() int { return cmdHost(p, []string{"test", "web1"}) })
	if code != 0 || !strings.Contains(out, "ech/edge/nginx: ok\n") || strings.Contains(out, "not generated yet") {
		t.Fatalf("host test after reconcile got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Remove remote file and repair via gibcert ech deploy --host web1 edge.
	if err := os.Remove(filepath.Join(dest, "current.ech")); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdECH(p, []string{"deploy", "--host", "web1", "edge"}) })
	if code != 0 || !strings.Contains(out, "nginx@web1: updated") {
		t.Fatalf("ech deploy --host got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dest, "current.ech")); err != nil {
		t.Fatalf("current.ech not restored by ech deploy --host: %v", err)
	}
}

func TestECHReloadRunsBeforeDNSPublication(t *testing.T) {
	dir := t.TempDir()
	deployDir := filepath.Join(dir, "deploy")
	orderLog := filepath.Join(dir, "order.log")

	dnsScript := filepath.Join(dir, "mock-gibdns.sh")
	script := fmt.Sprintf("#!/bin/sh\nGIBCERT_TEST_GIBDNS_HELPER=1 GIBCERT_TEST_ORDER_LOG=%q exec %q -test.run=TestMockGibDNSHelper\n", orderLog, os.Args[0])
	if err := os.WriteFile(dnsScript, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := fmt.Sprintf(`
provider mockdns {
  type dns
  driver exec
  command %s
}
ech edge {
  public-name public.example.com
  rotate {
    every 24h
    grace-period 2h
  }
  dns alias {
    provider mockdns
    mode replace
    type https
    ttl 300
    names ech.example.com
  }
  deploy nginx {
    current %s/current.ech
    previous %s/previous.ech
    after "echo deploy-after >> %s"
  }
  reload "echo reload >> %s"
}
`, dnsScript, deployDir, deployDir, orderLog, orderLog)
	cfgPath := filepath.Join(dir, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: cfgPath, State: filepath.Join(dir, "state")}

	out, errOut, code := captureCommand(t, func() int { return cmdApply(p, []string{"--yes"}) })
	if code != 0 {
		t.Fatalf("cmdApply got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	logBytes, err := os.ReadFile(orderLog)
	if err != nil {
		t.Fatalf("read order log: %v", err)
	}
	got := strings.TrimSpace(string(logBytes))
	want := "deploy-after\nreload\ndns"
	if got != want {
		t.Fatalf("event order = %q, want %q", got, want)
	}
}
