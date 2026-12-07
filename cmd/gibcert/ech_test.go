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

package main

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/ech"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func echTestFixture(t *testing.T, withPublicCert bool) (*paths.Paths, string) {
	t.Helper()
	dir := t.TempDir()
	deployDir := filepath.Join(dir, "deploy")
	var b strings.Builder
	b.WriteString("ca dev {\n  type local\n}\n")
	if withPublicCert {
		fmt.Fprintf(&b, `
certificate public.example.com {
  ca dev
  names public.example.com
  deploy web {
    fullchain %s/public-fullchain.pem
    key %s/public-privkey.pem
  }
}
`, deployDir, deployDir)
	}
	fmt.Fprintf(&b, `
ech edge {
  public-name public.example.com
  max-name-length 64
  key {
    kem x25519
  }
  rotate {
    every 24h
    grace-period 2h
  }
  deploy nginx {
    current %s/current.ech
    previous %s/previous.ech
    config %s/echconfig.bin
    config-pem %s/echconfig.pem
    config-b64 %s/echconfig.b64
    json %s/ech-keys.json
  }
}
`, deployDir, deployDir, deployDir, deployDir, deployDir, deployDir)

	cfgPath := filepath.Join(dir, "gibcert.scfg")
	if err := os.WriteFile(cfgPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return &paths.Paths{Config: cfgPath, State: filepath.Join(dir, "state")}, deployDir
}

func TestECHCheckPlanApplyListShowRotateDeployExport(t *testing.T) {
	// Missing public-name certificate triggers a non-fatal preflight warning.
	pWarn, _ := echTestFixture(t, false)
	out, errOut, code := captureCommand(t, func() int { return cmdCheck(pWarn, nil) })
	if code != 0 || !strings.Contains(out, "1 ech(s)") || !strings.Contains(errOut, "public-name") {
		t.Fatalf("cmdCheck warn got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Covered public-name certificate passes cleanly without warning.
	p, deployDir := echTestFixture(t, true)
	out, errOut, code = captureCommand(t, func() int { return cmdCheck(p, nil) })
	if code != 0 || !strings.Contains(out, "1 certificate(s), 1 ech(s)") || strings.Contains(errOut, "public-name") {
		t.Fatalf("cmdCheck clean got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Plan previews ECH bootstrap and pending deploy.
	out, errOut, code = captureCommand(t, func() int { return cmdPlan(p, nil) })
	if code != 0 {
		t.Fatalf("cmdPlan got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	for _, want := range []string{"ech edge: bootstrap", "deploy ech/edge/nginx: pending"} {
		if !strings.Contains(out, want) {
			t.Fatalf("cmdPlan stdout missing %q:\n%s", want, out)
		}
	}

	// Apply issues cert and bootstraps + deploys ECH.
	out, errOut, code = captureCommand(t, func() int { return cmdApply(p, []string{"--yes"}) })
	if code != 0 || !strings.Contains(out, "ech edge: bootstrapped") {
		t.Fatalf("cmdApply got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Steady-state plan is empty.
	out, errOut, code = captureCommand(t, func() int { return cmdPlan(p, nil) })
	if code != 0 || !strings.Contains(out, "no changes") {
		t.Fatalf("steady cmdPlan got code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// ech list and ech show display status and keys.
	out, errOut, code = captureCommand(t, func() int { return cmdECH(p, []string{"list"}) })
	if code != 0 || !strings.Contains(out, "edge") || !strings.Contains(out, "public.example.com") || !strings.Contains(out, "x25519") {
		t.Fatalf("cmdECH list got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdECH(p, []string{"show", "edge"}) })
	if code != 0 {
		t.Fatalf("cmdECH show got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	for _, want := range []string{"ech:          edge", "active:", "standby:", "echconfig:", "ech-current:", "[ok"} {
		if !strings.Contains(out, want) {
			t.Fatalf("cmdECH show missing %q:\n%s", want, out)
		}
	}

	// ech export supports b64, pem, raw, and rdata, all decoding identically.
	b64Out, errOut, code := captureCommand(t, func() int { return cmdECH(p, []string{"export", "edge"}) })
	if code != 0 {
		t.Fatalf("ech export b64 got code=%d stderr=%q", code, errOut)
	}
	rawFromB64, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Out))
	if err != nil {
		t.Fatalf("decode b64 export: %v", err)
	}
	if _, err := ech.ParseConfigList(rawFromB64); err != nil {
		t.Fatalf("ParseConfigList: %v", err)
	}

	rdataOut, errOut, code := captureCommand(t, func() int { return cmdECH(p, []string{"export", "--format", "rdata", "edge"}) })
	if code != 0 || strings.TrimSpace(rdataOut) != "ech="+strings.TrimSpace(b64Out) {
		t.Fatalf("ech export rdata got code=%d stdout=%q stderr=%q", code, rdataOut, errOut)
	}
	pemOut, errOut, code := captureCommand(t, func() int { return cmdECH(p, []string{"export", "--format", "pem", "edge"}) })
	if code != 0 {
		t.Fatalf("ech export pem got code=%d stderr=%q", code, errOut)
	}
	blk, _ := pem.Decode([]byte(pemOut))
	if blk == nil || blk.Type != "ECHCONFIG" || string(blk.Bytes) != string(rawFromB64) {
		t.Fatalf("ech export pem mismatch: %q", pemOut)
	}
	rawOut, errOut, code := captureCommand(t, func() int { return cmdECH(p, []string{"export", "--format", "raw", "edge"}) })
	if code != 0 || rawOut != string(rawFromB64) {
		t.Fatalf("ech export raw got code=%d len=%d want=%d stderr=%q", code, len(rawOut), len(rawFromB64), errOut)
	}

	// ech rotate rotates active -> retiring and generates a fresh active key.
	store := storage.New(p.State)
	metaBefore, err := store.LoadECHMeta("edge")
	if err != nil {
		t.Fatal(err)
	}
	firstActiveID := metaBefore.Active.ID

	out, errOut, code = captureCommand(t, func() int { return cmdECH(p, []string{"rotate", "edge"}) })
	if code != 0 || !strings.Contains(out, "ech edge: rotated") {
		t.Fatalf("ech rotate got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	metaAfter, err := store.LoadECHMeta("edge")
	if err != nil {
		t.Fatal(err)
	}
	if metaAfter.Active.ID == firstActiveID || metaAfter.Retiring == nil || metaAfter.Retiring.ID != firstActiveID {
		t.Fatalf("unexpected rotation metadata: active=%+v retiring=%+v", metaAfter.Active, metaAfter.Retiring)
	}

	// ech rotate --purge-retiring immediately removes previous and retiring keys.
	secondActiveID := metaAfter.Active.ID
	out, errOut, code = captureCommand(t, func() int { return cmdECH(p, []string{"rotate", "--purge-retiring", "edge"}) })
	if code != 0 || !strings.Contains(out, "purged retiring key") {
		t.Fatalf("ech rotate --purge-retiring got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	metaPurged, err := store.LoadECHMeta("edge")
	if err != nil {
		t.Fatal(err)
	}
	if metaPurged.Active.ID == secondActiveID || metaPurged.Retiring != nil || metaPurged.Standby == nil {
		t.Fatalf("unexpected emergency purge metadata: active=%+v retiring=%+v standby=%+v",
			metaPurged.Active, metaPurged.Retiring, metaPurged.Standby)
	}

	// ech deploy restores a deleted local destination file.
	curPath := filepath.Join(deployDir, "current.ech")
	if err := os.Remove(curPath); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdECH(p, []string{"deploy", "edge"}) })
	if code != 0 || !strings.Contains(out, "nginx: updated") {
		t.Fatalf("ech deploy got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(curPath); err != nil {
		t.Fatalf("current.ech not restored: %v", err)
	}

	// gibcert renew rotates due ECH keys automatically.
	metaPurged.Active.PublishedAt = time.Now().Add(-48 * time.Hour).UTC()
	if err := store.SaveECHMeta("edge", *metaPurged); err != nil {
		t.Fatal(err)
	}
	prevID := metaPurged.Active.ID
	out, errOut, code = captureCommand(t, func() int { return cmdRenew(p, []string{"--no-jitter", "--verbose"}) })
	if code != 0 || !strings.Contains(out, "ech edge: rotated") {
		t.Fatalf("cmdRenew got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	metaRenewed, err := store.LoadECHMeta("edge")
	if err != nil {
		t.Fatal(err)
	}
	if metaRenewed.Active.ID == prevID {
		t.Fatal("cmdRenew did not rotate due ECH key")
	}
}

func TestECHUsagePruneAndCompletion(t *testing.T) {
	p, _ := echTestFixture(t, true)
	store := storage.New(p.State)
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveECHMeta("orphan-edge", storage.ECHMeta{
		Name:   "orphan-edge",
		Active: &storage.ECHKeyRecord{ID: "k-old", PublicName: "old.example", KEM: "x25519"},
	}); err != nil {
		t.Fatal(err)
	}

	// Usage checks.
	if _, errOut, code := captureCommand(t, func() int { return cmdECH(p, nil) }); code != 2 || !strings.Contains(errOut, "usage: gibcert ech") {
		t.Fatalf("cmdECH empty got code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := captureCommand(t, func() int { return cmdECH(p, []string{"bogus"}) }); code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("cmdECH bogus got code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := captureCommand(t, func() int { return cmdECH(p, []string{"export", "--format", "xml", "edge"}) }); code != 2 || !strings.Contains(errOut, "unknown format") {
		t.Fatalf("cmdECH export bad format got code=%d stderr=%q", code, errOut)
	}
	if out, _, code := captureCommand(t, func() int { return cmdHelp([]string{"ech"}) }); code != 0 || !strings.Contains(out, "gibcert ech reconcile") {
		t.Fatalf("cmdHelp ech got code=%d stdout=%q", code, out)
	}

	// Completion lists both configured and orphaned ECH names.
	out, _, code := captureCommand(t, func() int { return cmdInternalComplete(p, []string{"echs"}) })
	if code != 0 || !strings.Contains(out, "edge") || !strings.Contains(out, "orphan-edge") {
		t.Fatalf("__complete echs got code=%d stdout=%q", code, out)
	}

	// Prune --ech removes orphan-edge and keeps configured state.
	out, errOut, code := captureCommand(t, func() int { return cmdPrune(p, []string{"--ech", "--dry-run"}) })
	if code != 0 || !strings.Contains(out, "remove  ech/orphan-edge") {
		t.Fatalf("prune --ech --dry-run got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	out, errOut, code = captureCommand(t, func() int { return cmdPrune(p, []string{"--ech", "--yes"}) })
	if code != 0 || !strings.Contains(out, "removed ech/orphan-edge") {
		t.Fatalf("prune --ech --yes got code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(store.ECHDir("orphan-edge")); !os.IsNotExist(err) {
		t.Fatalf("orphan-edge still exists: %v", err)
	}
}

func TestReloadQueueFlushSubsetDedupesCertAndECH(t *testing.T) {
	q := newReloadQueue()
	q.add(&config.Certificate{Name: "public.example", Reloads: []string{"true"}})
	q.addECH(&config.ECH{Name: "edge", Reloads: []string{"true"}})
	if errs := q.flushSubset([]string{"true"}, false); len(errs) != 0 {
		t.Fatalf("flushSubset errs: %v", errs)
	}
	if len(q.order) != 0 || len(q.certs) != 0 {
		t.Fatalf("queue not drained after flushSubset: order=%v certs=%v", q.order, q.certs)
	}
}
