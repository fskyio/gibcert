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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/paths"
)

func TestTwoPhaseCertIssueAndReadOnlyStateDeploy(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	deployStateDir := filepath.Join(root, "deploy-state")
	outDir := filepath.Join(root, "deployed")
	reloadLog := filepath.Join(root, "reloads.log")

	cfgText := fmt.Sprintf(`
ca dev {
  type local
}

certificate a {
  ca dev
  names a.example
  deploy web {
    fullchain %s/a-fullchain.pem
    key %s/a-privkey.pem
    mode 0640
  }
  reload "printf '%%s;' \"$GIBCERT_CHANGED_CERTS\" >> %s"
}

certificate b {
  ca dev
  names b.example
  deploy web {
    fullchain %s/b-fullchain.pem
    key %s/b-privkey.pem
    mode 0640
  }
  reload "printf '%%s;' \"$GIBCERT_CHANGED_CERTS\" >> %s"
}
`, outDir, outDir, reloadLog, outDir, outDir, reloadLog)
	cfgPath := filepath.Join(root, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: cfgPath, State: stateDir, DeployState: deployStateDir}

	// plan --no-deploy shows issuance/CA actions and omits deploy actions.
	out, errOut, code := captureCommand(t, func() int { return cmdPlan(p, []string{"--no-deploy"}) })
	if code != 0 {
		t.Fatalf("plan --no-deploy: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if strings.Contains(out, "deploy ") {
		t.Fatalf("plan --no-deploy included deploy actions:\n%s", out)
	}

	// Phase 1 (issuer): apply --yes --no-deploy issues canonical material only.
	out, errOut, code = captureCommand(t, func() int { return cmdApply(p, []string{"--yes", "--no-deploy"}) })
	if code != 0 {
		t.Fatalf("apply --no-deploy: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(outDir, "a-fullchain.pem")); !os.IsNotExist(err) {
		t.Fatalf("apply --no-deploy wrote deployed file: %v", err)
	}
	if _, err := os.Stat(deployStateDir); !os.IsNotExist(err) {
		t.Fatalf("apply --no-deploy created deploy-state-dir: %v", err)
	}
	if _, err := os.Stat(reloadLog); !os.IsNotExist(err) {
		t.Fatalf("apply --no-deploy ran reload hook: %v", err)
	}

	// Make stateDir read-only when running non-root to verify deployer never
	// writes to the issuer state directory or its lock.
	if os.Geteuid() != 0 {
		if err := chmodTree(stateDir, 0o555, 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chmodTree(stateDir, 0o755, 0o644) })
	}

	// Phase 2 (deployer): deploy --all installs both certs and coalesces reload.
	out, errOut, code = captureCommand(t, func() int { return cmdDeploy(p, []string{"--all", "--verbose"}) })
	if code != 0 {
		t.Fatalf("deploy --all: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	for _, f := range []string{"a-fullchain.pem", "a-privkey.pem", "b-fullchain.pem", "b-privkey.pem"} {
		if _, err := os.Stat(filepath.Join(outDir, f)); err != nil {
			t.Fatalf("missing deployed file %s: %v", f, err)
		}
	}
	reloads, err := os.ReadFile(reloadLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(reloads)) != "a,b;" {
		t.Fatalf("reloads = %q, want single coalesced a,b;", reloads)
	}
	if _, err := os.Stat(filepath.Join(deployStateDir, "certs", "a.json")); err != nil {
		t.Fatalf("deploy state for a missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(deployStateDir, "deploy.lock")); err != nil {
		t.Fatalf("deploy lock missing: %v", err)
	}

	// Subsequent renew --no-deploy sees certs are valid and touches nothing.
	if os.Geteuid() != 0 {
		if err := chmodTree(stateDir, 0o755, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, errOut, code = captureCommand(t, func() int { return cmdRenew(p, []string{"--no-jitter", "--no-deploy"}) })
	if code != 0 {
		t.Fatalf("renew --no-deploy: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestTwoPhaseECHReconcileHoldsBackDNSUntilDeployed(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	deployStateDir := filepath.Join(root, "deploy-state")
	deployDir := filepath.Join(root, "ech-deploy")
	orderLog := filepath.Join(root, "order.log")

	dnsCmd := filepath.Join(root, "mock-gibdns.sh")
	script := fmt.Sprintf("#!/bin/sh\nGIBCERT_TEST_GIBDNS_HELPER=1 GIBCERT_TEST_ORDER_LOG=%q exec %q -test.run=TestMockGibDNSHelper\n", orderLog, os.Args[0])
	if err := os.WriteFile(dnsCmd, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfgText := fmt.Sprintf(`
provider mockdns {
  type dns
  driver exec
  command %s
}

ech edge {
  public-name public.example.com
  deploy nginx {
    current %s/current.ech
    mode 0640
  }
  dns https {
    provider mockdns
    mode replace
    type https
    names app.example.com
  }
}
`, dnsCmd, deployDir)
	cfgPath := filepath.Join(root, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: cfgPath, State: stateDir, DeployState: deployStateDir}

	// Pass 1 (issuer): stages ECH key and holds back DNS until deploy runs.
	out, errOut, code := captureCommand(t, func() int { return cmdECHReconcile(p, []string{"--no-deploy", "--all"}) })
	if code != 0 {
		t.Fatalf("ech reconcile --no-deploy pass 1: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(out, "dns skipped") {
		t.Fatalf("pass 1 did not hold back DNS:\n%s", out)
	}
	if _, err := os.Stat(orderLog); !os.IsNotExist(err) {
		t.Fatalf("pass 1 published DNS before deploy ran")
	}
	if _, err := os.Stat(filepath.Join(deployDir, "current.ech")); !os.IsNotExist(err) {
		t.Fatalf("pass 1 wrote ECH deploy file despite --no-deploy")
	}

	// Pass 2 (deployer): deploy --all installs the staged ECH key.
	out, errOut, code = captureCommand(t, func() int { return cmdDeploy(p, []string{"--all"}) })
	if code != 0 {
		t.Fatalf("deploy --all: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(deployDir, "current.ech")); err != nil {
		t.Fatalf("staged ECH file not deployed: %v", err)
	}

	// Pass 3 (issuer): sees staged ECH key is deployed, publishes DNS, promotes active.
	out, errOut, code = captureCommand(t, func() int { return cmdECHReconcile(p, []string{"--no-deploy", "--all"}) })
	if code != 0 {
		t.Fatalf("ech reconcile --no-deploy pass 3: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(out, "dns updated") {
		t.Fatalf("pass 3 did not publish DNS:\n%s", out)
	}
	dnsLog, err := os.ReadFile(orderLog)
	if err != nil || !strings.Contains(string(dnsLog), "dns") {
		t.Fatalf("DNS mock was not called in pass 3: %q, %v", dnsLog, err)
	}
	meta, err := newStore(p).LoadECHMeta("edge")
	if err != nil || meta.Staged != nil || meta.Active == nil {
		t.Fatalf("ECH meta after pass 3 = %+v, %v; want active promoted and staged cleared", meta, err)
	}
}

func chmodTree(root string, dirMode, fileMode os.FileMode) error {
	// Walk bottom-up for read-only and top-down for restoring write access.
	var dirs []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if dirMode&0o200 != 0 {
				if cerr := os.Chmod(path, dirMode); cerr != nil {
					return cerr
				}
			} else {
				dirs = append(dirs, path)
			}
			return nil
		}
		return os.Chmod(path, fileMode)
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i], dirMode); err != nil {
			return err
		}
	}
	return nil
}
