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

package ech

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/deploy"
	"gitfield.org/fsky/gibcert/internal/storage"
)

type fakeRRSetEditor struct {
	rrsets         map[string]challenge.RRSet
	failNextWrite  error
	conflictOnce   bool
	replaceCalls   int
	recordedWrites []challenge.RRSet
}

func newFakeRRSetEditor() *fakeRRSetEditor {
	return &fakeRRSetEditor{rrsets: map[string]challenge.RRSet{}}
}

func (f *fakeRRSetEditor) key(owner, typ string) string {
	owner = strings.ToLower(owner)
	if !strings.HasSuffix(owner, ".") {
		owner += "."
	}
	return owner + "|" + strings.ToUpper(typ)
}

func (f *fakeRRSetEditor) AddRecord(context.Context, challenge.EditRequest) error    { return nil }
func (f *fakeRRSetEditor) RemoveRecord(context.Context, challenge.EditRequest) error { return nil }

func (f *fakeRRSetEditor) GetRRSet(_ context.Context, owner, typ string) (challenge.RRSet, error) {
	rec, ok := f.rrsets[f.key(owner, typ)]
	if !ok {
		return challenge.RRSet{Owner: owner, Type: typ, Exists: false}, nil
	}
	return rec, nil
}

func (f *fakeRRSetEditor) ReplaceRRSet(_ context.Context, rrset challenge.RRSet, opts challenge.ReplaceOptions) (int, error) {
	f.replaceCalls++
	if f.failNextWrite != nil {
		err := f.failNextWrite
		f.failNextWrite = nil
		return 0, err
	}
	if f.conflictOnce {
		f.conflictOnce = false
		return 0, challenge.ErrConflict
	}
	k := f.key(rrset.Owner, rrset.Type)
	if opts.IfRevision != "" {
		cur, ok := f.rrsets[k]
		if !ok || cur.Revision != opts.IfRevision {
			return 0, challenge.ErrConflict
		}
	}
	f.recordedWrites = append(f.recordedWrites, rrset)
	if len(rrset.RData) == 0 {
		delete(f.rrsets, k)
		return 0, nil
	}
	rrset.Exists = true
	rrset.Revision = fmt.Sprintf("rev-%d", f.replaceCalls)
	f.rrsets[k] = rrset
	return rrset.TTL, nil
}

type fakeRemoteDeploy struct {
	failHosts map[string]error
	applied   map[string][]deploy.Request
}

func (f *fakeRemoteDeploy) Apply(host *config.Host, req deploy.Request, _ io.Writer) (deploy.Result, error) {
	if f.applied == nil {
		f.applied = map[string][]deploy.Request{}
	}
	if err := f.failHosts[host.Name]; err != nil {
		return deploy.Result{Target: req.Target, Host: host.Name}, err
	}
	f.applied[host.Name] = append(f.applied[host.Name], req)
	kinds := make([]string, 0, len(req.Files))
	for _, file := range req.Files {
		kinds = append(kinds, file.Kind)
	}
	return deploy.Result{Target: req.Target, Host: host.Name, Changed: kinds}, nil
}

func TestReconcileLifecycleBootstrapRotatePurge(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	curPath := filepath.Join(outDir, "current.ech")
	prevPath := filepath.Join(outDir, "previous.ech")

	editor := newFakeRRSetEditor()
	cfg := &config.Config{
		Providers: []*config.Provider{{Name: "pdns", Type: "dns", Driver: "powerdns"}},
		ECHs: []*config.ECH{{
			Name:          "edge",
			PublicName:    "public.example.com",
			MaxNameLength: 64,
			Key:           config.ECHKeySpec{KEM: "x25519"},
			Rotate: config.ECHRotateSpec{
				Every:       24 * time.Hour,
				GracePeriod: 2 * time.Hour,
			},
			DNS: []*config.ECHDNS{{
				Name:     "web",
				Provider: "pdns",
				Mode:     "replace",
				Type:     "https",
				TTL:      300,
				Priority: 1,
				Target:   ".",
				ALPN:     []string{"h2", "h3"},
				Names:    []string{"ech.example.com"},
			}},
			Deploys: []*config.ECHDeploy{{
				Name:     "nginx",
				Current:  curPath,
				Previous: prevPath,
			}},
		}},
	}
	e := cfg.ECHs[0]
	factory := func(*config.Provider, io.Writer) (challenge.DNSEditor, error) { return editor, nil }

	// 1. Bootstrap at t0.
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	res, err := Reconcile(context.Background(), cfg, store, e, ReconcileOptions{
		Now: t0, Out: io.Discard, EditorFactory: factory,
	})
	if err != nil {
		t.Fatalf("bootstrap Reconcile: %v", err)
	}
	if !res.Bootstrapped || !res.DeployChanged || !res.DNSPublished {
		t.Fatalf("bootstrap result = %+v", res)
	}
	meta1, err := store.LoadECHMeta("edge")
	if err != nil || meta1.Active == nil || meta1.Standby == nil || meta1.Retiring != nil {
		t.Fatalf("meta1 = %+v, err=%v", meta1, err)
	}
	k1ID := meta1.Active.ID
	k1B64 := meta1.Active.ConfigListB64

	// Both current.ech and previous.ech must be valid RFC 9934 PEMs.
	curRaw, _ := os.ReadFile(curPath)
	prevRaw, _ := os.ReadFile(prevPath)
	curKP, err := ParsePEM(curRaw)
	if err != nil || curKP.ConfigID != meta1.Active.ConfigID {
		t.Fatalf("current.ech parse: kp=%+v err=%v", curKP, err)
	}
	prevKP, err := ParsePEM(prevRaw)
	if err != nil || prevKP.ConfigID != meta1.Standby.ConfigID {
		t.Fatalf("previous.ech standby parse: kp=%+v err=%v", prevKP, err)
	}
	dnsRec := editor.rrsets["ech.example.com.|HTTPS"]
	if len(dnsRec.RData) != 1 || !strings.Contains(dnsRec.RData[0], "ech="+k1B64) {
		t.Fatalf("published DNS = %+v", dnsRec)
	}

	// 2. Steady state at t0 + 1h is a complete no-op.
	res, err = Reconcile(context.Background(), cfg, store, e, ReconcileOptions{
		Now: t0.Add(time.Hour), Out: io.Discard, EditorFactory: factory,
	})
	if err != nil {
		t.Fatalf("steady Reconcile: %v", err)
	}
	if res.Bootstrapped || res.Rotated || res.DeployChanged || res.DNSPublished {
		t.Fatalf("steady state changed unexpectedly: %+v", res)
	}

	// 3. Rotation at t0 + 24h: K2 becomes active, K1 moves to previous.ech and retiring.
	tRotate := t0.Add(24 * time.Hour)
	res, err = Reconcile(context.Background(), cfg, store, e, ReconcileOptions{
		Now: tRotate, Out: io.Discard, EditorFactory: factory,
	})
	if err != nil {
		t.Fatalf("rotate Reconcile: %v", err)
	}
	if !res.Rotated || !res.DeployChanged || !res.DNSPublished {
		t.Fatalf("rotate result = %+v", res)
	}
	meta2, _ := store.LoadECHMeta("edge")
	if meta2.Active == nil || meta2.Retiring == nil || meta2.Retiring.ID != k1ID {
		t.Fatalf("meta2 = %+v", meta2)
	}
	if meta2.Active.ConfigID == meta2.Retiring.ConfigID {
		t.Fatalf("rotated config_id collided: %d", meta2.Active.ConfigID)
	}
	curRaw, _ = os.ReadFile(curPath)
	prevRaw, _ = os.ReadFile(prevPath)
	if kp, err := ParsePEM(curRaw); err != nil || kp.ConfigID != meta2.Active.ConfigID {
		t.Fatalf("rotated current.ech: %+v, %v", kp, err)
	}
	if kp, err := ParsePEM(prevRaw); err != nil || kp.ConfigID != meta2.Retiring.ConfigID {
		t.Fatalf("rotated previous.ech should hold real K1: %+v, %v", kp, err)
	}
	dnsRec = editor.rrsets["ech.example.com.|HTTPS"]
	if !strings.Contains(dnsRec.RData[0], "ech="+meta2.Active.ConfigListB64) {
		t.Fatalf("DNS after rotate = %+v", dnsRec)
	}

	// 4. After grace period (tRotate + 2h): K1 is wiped from previous.ech and
	// deleted from canonical state, replaced by a fresh valid standby PEM.
	tPurge := tRotate.Add(2 * time.Hour)
	res, err = Reconcile(context.Background(), cfg, store, e, ReconcileOptions{
		Now: tPurge, Out: io.Discard, EditorFactory: factory,
	})
	if err != nil {
		t.Fatalf("purge Reconcile: %v", err)
	}
	if !res.PurgedKey || !res.DeployChanged || res.DNSPublished {
		t.Fatalf("purge result = %+v", res)
	}
	meta3, _ := store.LoadECHMeta("edge")
	if meta3.Retiring != nil || meta3.Standby == nil {
		t.Fatalf("meta3 after purge = %+v", meta3)
	}
	if _, _, err := store.ReadECHKeyFiles("edge", k1ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired K1 private key was not deleted from canonical state: err=%v", err)
	}
	prevRaw, _ = os.ReadFile(prevPath)
	if kp, err := ParsePEM(prevRaw); err != nil || kp.ConfigID != meta3.Standby.ConfigID {
		t.Fatalf("previous.ech after purge should hold valid standby: %+v, %v", kp, err)
	}
}

func TestReconcileHoldsBackDNSWhenRemoteHostFails(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	editor := newFakeRRSetEditor()
	remote := &fakeRemoteDeploy{failHosts: map[string]error{}}
	hosts := []*config.Host{
		{Name: "web1", Address: "192.0.2.1"},
		{Name: "web2", Address: "192.0.2.2"},
	}
	cfg := &config.Config{
		Providers: []*config.Provider{{Name: "pdns", Type: "dns", Driver: "powerdns"}},
		Hosts:     hosts,
		ECHs: []*config.ECH{{
			Name:          "edge",
			PublicName:    "public.example.com",
			MaxNameLength: 64,
			Key:           config.ECHKeySpec{KEM: "x25519"},
			Rotate:        config.ECHRotateSpec{Every: 24 * time.Hour, GracePeriod: 24 * time.Hour},
			DNS: []*config.ECHDNS{{
				Name: "web", Provider: "pdns", Mode: "replace", Type: "https",
				TTL: 300, Priority: 1, Target: ".", Names: []string{"ech.example.com"},
			}},
			Deploys: []*config.ECHDeploy{{
				Name: "nginx", Hosts: []string{"web1", "web2"},
				Current: "/etc/nginx/ech/current.ech", Previous: "/etc/nginx/ech/previous.ech",
			}},
		}},
	}
	e := cfg.ECHs[0]
	opts := func(now time.Time) ReconcileOptions {
		return ReconcileOptions{
			Now:           now,
			Out:           io.Discard,
			DeployOpts:    []deploy.Option{deploy.WithRemote(remote, hosts)},
			EditorFactory: func(*config.Provider, io.Writer) (challenge.DNSEditor, error) { return editor, nil },
		}
	}

	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := Reconcile(context.Background(), cfg, store, e, opts(t0)); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	meta1, _ := store.LoadECHMeta("edge")
	k1B64 := meta1.Active.ConfigListB64

	// Break web2 before rotation.
	remote.failHosts["web2"] = errors.New("connection refused")
	t1 := t0.Add(24 * time.Hour)
	res, err := Reconcile(context.Background(), cfg, store, e, opts(t1))
	if err == nil {
		t.Fatal("expected error when web2 failed")
	}
	if !res.DNSHeldBack || res.DNSPublished {
		t.Fatalf("expected DNS held back, got %+v", res)
	}
	// DNS MUST still advertise K1, not K2.
	if got := editor.rrsets["ech.example.com.|HTTPS"].RData[0]; !strings.Contains(got, "ech="+k1B64) {
		t.Fatalf("DNS changed despite failed deploy: %s", got)
	}
	metaMid, _ := store.LoadECHMeta("edge")
	if metaMid.Staged == nil || metaMid.Active.ID != meta1.Active.ID {
		t.Fatalf("staged key should remain pending: %+v", metaMid)
	}
	web1CallsBefore := len(remote.applied["web1"])

	// Bring web2 back: web1 is NOT contacted again, web2 receives K2, DNS flips to K2.
	delete(remote.failHosts, "web2")
	res, err = Reconcile(context.Background(), cfg, store, e, opts(t1.Add(5*time.Minute)))
	if err != nil {
		t.Fatalf("retry Reconcile: %v", err)
	}
	if !res.Rotated || !res.DNSPublished || res.DNSHeldBack {
		t.Fatalf("retry result = %+v", res)
	}
	if len(remote.applied["web1"]) != web1CallsBefore {
		t.Fatalf("web1 was contacted again unnecessarily")
	}
	meta2, _ := store.LoadECHMeta("edge")
	if meta2.Staged != nil || meta2.Active.ID != metaMid.Staged.ID {
		t.Fatalf("expected staged key promoted: %+v", meta2)
	}
	if got := editor.rrsets["ech.example.com.|HTTPS"].RData[0]; !strings.Contains(got, "ech="+meta2.Active.ConfigListB64) {
		t.Fatalf("DNS did not flip to K2: %s", got)
	}
}

func TestReconcilePatchModePreservesHintsAndRetriesConflicts(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	editor := newFakeRRSetEditor()
	editor.rrsets["example.com.|HTTPS"] = challenge.RRSet{
		Owner:    "example.com.",
		Type:     "HTTPS",
		TTL:      300,
		Revision: "rev-0",
		Exists:   true,
		RData:    []string{`1 . alpn="h2,h3" ipv4hint=192.0.2.1 ipv6hint=2001:db8::1`},
	}
	editor.conflictOnce = true

	cfg := &config.Config{
		Providers: []*config.Provider{{Name: "pdns", Type: "dns", Driver: "powerdns"}},
		ECHs: []*config.ECH{{
			Name:          "edge",
			PublicName:    "public.example.com",
			MaxNameLength: 64,
			Key:           config.ECHKeySpec{KEM: "x25519"},
			Rotate:        config.ECHRotateSpec{Every: 24 * time.Hour, GracePeriod: 2 * time.Hour},
			DNS: []*config.ECHDNS{{
				Name: "web", Provider: "pdns", Mode: "patch", Type: "https",
				Names: []string{"example.com"},
			}},
		}},
	}
	factory := func(*config.Provider, io.Writer) (challenge.DNSEditor, error) { return editor, nil }

	var out bytes.Buffer
	res, err := Reconcile(context.Background(), cfg, store, cfg.ECHs[0], ReconcileOptions{
		Now: time.Now().UTC(), Out: &out, EditorFactory: factory,
	})
	if err != nil {
		t.Fatalf("patch Reconcile: %v", err)
	}
	if !res.DNSPublished || editor.replaceCalls != 2 {
		t.Fatalf("expected conflict retry (2 calls), got calls=%d res=%+v", editor.replaceCalls, res)
	}
	got := editor.rrsets["example.com.|HTTPS"].RData[0]
	if !strings.Contains(got, `ipv4hint=192.0.2.1`) || !strings.Contains(got, `ipv6hint=2001:db8::1`) || !strings.Contains(got, `alpn="h2,h3"`) || !strings.Contains(got, `ech=`) {
		t.Fatalf("patched RData lost hints or ech: %s", got)
	}

	// AliasMode-only RRset must be rejected cleanly.
	editor.rrsets["alias.example.com.|HTTPS"] = challenge.RRSet{
		Owner: "alias.example.com.", Type: "HTTPS", TTL: 300, Revision: "rev-a", Exists: true,
		RData: []string{`0 ech.example.com.`},
	}
	cfg.ECHs[0].DNS[0].Names = []string{"alias.example.com"}
	if _, err := Reconcile(context.Background(), cfg, store, cfg.ECHs[0], ReconcileOptions{
		Now: time.Now().UTC(), Out: io.Discard, EditorFactory: factory,
	}); err == nil || !strings.Contains(err.Error(), "AliasMode") {
		t.Fatalf("AliasMode error = %v, want AliasMode error", err)
	}

	// Existing record TTL >= grace-period must be rejected cleanly.
	editor.rrsets["longttl.example.com.|HTTPS"] = challenge.RRSet{
		Owner: "longttl.example.com.", Type: "HTTPS", TTL: 7200, Revision: "rev-t", Exists: true,
		RData: []string{`1 . alpn="h2"`},
	}
	cfg.ECHs[0].DNS[0].Names = []string{"longttl.example.com"}
	if _, err := Reconcile(context.Background(), cfg, store, cfg.ECHs[0], ReconcileOptions{
		Now: time.Now().UTC(), Out: io.Discard, EditorFactory: factory,
	}); err == nil || !strings.Contains(err.Error(), "rotate.grace-period") {
		t.Fatalf("long TTL error = %v, want grace-period error", err)
	}
}

func TestReconcileEmergencyPurgeDropsCompromisedKeyImmediately(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	curPath := filepath.Join(outDir, "current.ech")
	prevPath := filepath.Join(outDir, "previous.ech")
	cfg := &config.Config{
		ECHs: []*config.ECH{{
			Name:          "edge",
			PublicName:    "public.example.com",
			MaxNameLength: 64,
			Key:           config.ECHKeySpec{KEM: "x25519"},
			Rotate:        config.ECHRotateSpec{Every: 24 * time.Hour, GracePeriod: 24 * time.Hour},
			Deploys:       []*config.ECHDeploy{{Name: "nginx", Current: curPath, Previous: prevPath}},
		}},
	}
	e := cfg.ECHs[0]
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := Reconcile(context.Background(), cfg, store, e, ReconcileOptions{Now: t0}); err != nil {
		t.Fatal(err)
	}
	meta1, _ := store.LoadECHMeta("edge")
	k1ID := meta1.Active.ID

	res, err := Reconcile(context.Background(), cfg, store, e, ReconcileOptions{
		Now:           t0.Add(time.Minute),
		ForceRotate:   true,
		PurgeRetiring: true,
	})
	if err != nil {
		t.Fatalf("emergency rotate: %v", err)
	}
	if !res.Rotated || !res.PurgedKey {
		t.Fatalf("res = %+v", res)
	}
	meta2, _ := store.LoadECHMeta("edge")
	if meta2.Retiring != nil {
		t.Fatalf("expected no retiring key after emergency purge, got %+v", meta2.Retiring)
	}
	if _, _, err := store.ReadECHKeyFiles("edge", k1ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("compromised K1 still on disk: %v", err)
	}
	prevRaw, _ := os.ReadFile(prevPath)
	prevKP, err := ParsePEM(prevRaw)
	if err != nil || prevKP.ConfigID == meta1.Active.ConfigID {
		t.Fatalf("previous.ech still holds compromised key or invalid PEM: %+v, %v", prevKP, err)
	}
}

func TestReconcileEmergencyPurgePersistsAcrossRetry(t *testing.T) {
	dir := t.TempDir()
	store := storage.New(dir)
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	curPath := filepath.Join(dir, "current.ech")
	prevPath := filepath.Join(dir, "previous.ech")
	cfg := &config.Config{
		ECHs: []*config.ECH{{
			Name:          "edge",
			PublicName:    "public.example.com",
			MaxNameLength: 64,
			Key:           config.ECHKeySpec{KEM: "x25519"},
			Rotate:        config.ECHRotateSpec{Every: 24 * time.Hour, GracePeriod: 24 * time.Hour},
			Deploys:       []*config.ECHDeploy{{Name: "nginx", Current: curPath, Previous: prevPath}},
		}},
	}
	e := cfg.ECHs[0]
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := Reconcile(context.Background(), cfg, store, e, ReconcileOptions{Now: t0}); err != nil {
		t.Fatal(err)
	}
	meta1, _ := store.LoadECHMeta("edge")
	k1ID := meta1.Active.ID

	// Simulate an emergency rotate whose first pass fails after staging (NoDeploy holds promotion).
	if _, err := Reconcile(context.Background(), cfg, store, e, ReconcileOptions{
		Now:           t0.Add(time.Minute),
		ForceRotate:   true,
		PurgeRetiring: true,
		NoDeploy:      true,
	}); err != nil {
		t.Fatalf("staged emergency rotate: %v", err)
	}
	stagedMeta, _ := store.LoadECHMeta("edge")
	if stagedMeta.Staged == nil || !stagedMeta.StagedPurgeRetiring {
		t.Fatalf("expected persisted StagedPurgeRetiring on staged meta, got %+v", stagedMeta)
	}

	// Follow-up plain Reconcile (without PurgeRetiring flag) must still purge K1.
	res, err := Reconcile(context.Background(), cfg, store, e, ReconcileOptions{
		Now: t0.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("retry reconcile: %v", err)
	}
	if !res.Rotated || !res.PurgedKey {
		t.Fatalf("res = %+v, want rotated+purged", res)
	}
	meta2, _ := store.LoadECHMeta("edge")
	if meta2.Retiring != nil || meta2.StagedPurgeRetiring {
		t.Fatalf("meta2 = %+v, want no retiring key and cleared purge flag", meta2)
	}
	if _, _, err := store.ReadECHKeyFiles("edge", k1ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("compromised K1 still on disk: %v", err)
	}
	prevRaw, _ := os.ReadFile(prevPath)
	prevKP, err := ParsePEM(prevRaw)
	if err != nil || prevKP.ConfigID == meta1.Active.ConfigID {
		t.Fatalf("previous.ech re-deployed compromised key: %+v, %v", prevKP, err)
	}
}
