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
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/deploy"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// Decision summarizes the offline status and pending actions for one ECH block.
// It is shared by plan, apply, renew, ech list, ech show, and ech reconcile.
type Decision struct {
	Bootstrap    bool
	Rotate       bool
	RotateReason string
	PendingStage bool
	PurgeRetire  bool
	DNSReconcile bool
	DNSReason    string
	NextRotateAt time.Time
	RetireAt     time.Time
	MetaError    error
}

// ReconcileOptions configures one ECH reconciliation pass.
type ReconcileOptions struct {
	Now           time.Time
	Out           io.Writer
	ForceRotate   bool
	PurgeRetiring bool
	// NoDeploy skips local and remote deployment. When deploy targets are
	// configured, DNS publication for a staged key is held back until deploy
	// state records that every target holds the staged material.
	NoDeploy   bool
	DeployOpts []deploy.Option
	// AfterDeploy, when set, runs after all deploy targets succeed and before
	// a staged key is published to DNS. Returning an error holds back DNS
	// publication so servers load the new key before clients discover it.
	AfterDeploy   func(ctx context.Context, res ReconcileResult) error
	EditorFactory func(p *config.Provider, out io.Writer) (challenge.DNSEditor, error)
}

// ReconcileResult reports what Reconcile changed.
type ReconcileResult struct {
	Bootstrapped  bool
	Rotated       bool
	PurgedKey     bool
	DeployResults []deploy.Result
	DeployChanged bool
	DNSPublished  bool
	DNSHeldBack   bool
}

// Evaluate inspects canonical ECH state against configuration without touching
// remote hosts or DNS.
func Evaluate(e *config.ECH, store *storage.Store, now time.Time) Decision {
	meta, err := store.LoadECHMeta(e.Name)
	if errors.Is(err, os.ErrNotExist) {
		d := Decision{
			Bootstrap:    true,
			RotateReason: "no active ECH key",
		}
		if len(e.DNS) > 0 {
			d.DNSReconcile = true
			d.DNSReason = "ECH DNS records not published"
		}
		return d
	}
	if err != nil {
		return Decision{MetaError: err}
	}

	var d Decision
	if meta.Retiring != nil {
		d.RetireAt = meta.Retiring.RetireAfter
		if !meta.Retiring.RetireAfter.IsZero() && !now.Before(meta.Retiring.RetireAfter) {
			d.PurgeRetire = true
		}
	}

	if meta.Staged != nil {
		if !recordMatchesConfig(meta.Staged, e) {
			d.Rotate = true
			d.RotateReason = "staged ECH key differs from configuration"
		} else if keyFilesMissing(store, e.Name, meta.Staged.ID) {
			d.Rotate = true
			d.RotateReason = "staged ECH key files missing"
		} else {
			d.PendingStage = true
		}
	}

	switch {
	case meta.Active == nil && meta.Staged == nil:
		d.Bootstrap = true
		d.RotateReason = "no active ECH key"
	case meta.Active != nil:
		anchor := activeAnchor(meta.Active)
		if !anchor.IsZero() {
			d.NextRotateAt = anchor.Add(e.Rotate.Every)
		}
		if !d.PendingStage && !d.Rotate {
			switch {
			case keyFilesMissing(store, e.Name, meta.Active.ID):
				d.Rotate = true
				d.RotateReason = "active ECH key files missing"
			case !recordMatchesConfig(meta.Active, e):
				d.Rotate = true
				d.RotateReason = "ECH key configuration differs"
			case !d.NextRotateAt.IsZero() && !now.Before(d.NextRotateAt):
				d.Rotate = true
				d.RotateReason = "rotation interval elapsed"
			}
		}
	}

	if d.Bootstrap || d.Rotate || d.PendingStage {
		if len(e.DNS) > 0 {
			d.DNSReconcile = true
			if d.Bootstrap {
				d.DNSReason = "publish initial ECHConfig"
			} else if d.PendingStage {
				d.DNSReason = "complete pending ECH key rollout"
			} else {
				d.DNSReason = "publish rotated ECHConfig"
			}
		} else if hasStaleReplaceDNS(e, meta) {
			d.DNSReconcile = true
			d.DNSReason = "remove stale ECH DNS records"
		}
	} else if meta.Active != nil {
		if reason := DNSReconcileReason(e, meta, meta.Active.ConfigListB64); reason != "" {
			d.DNSReconcile = true
			d.DNSReason = reason
		}
	}
	return d
}

// Reconcile brings one ECH block's canonical keys, local/remote deploy targets,
// and DNS HTTPS/SVCB records in line with e using deploy-before-DNS ordering.
func Reconcile(ctx context.Context, cfg *config.Config, store *storage.Store, e *config.ECH, opts ReconcileOptions) (ReconcileResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	var res ReconcileResult

	meta, err := store.LoadECHMeta(e.Name)
	if errors.Is(err, os.ErrNotExist) {
		meta = &storage.ECHMeta{Name: e.Name}
	} else if err != nil {
		return res, fmt.Errorf("load ech metadata: %w", err)
	}

	decision := Evaluate(e, store, now)
	if decision.MetaError != nil {
		return res, fmt.Errorf("load ech metadata: %w", decision.MetaError)
	}

	emergencyPurge := (opts.PurgeRetiring && opts.ForceRotate) || (meta.Staged != nil && meta.StagedPurgeRetiring)
	purgeRetiring := meta.Retiring != nil && (opts.PurgeRetiring || emergencyPurge || decision.PurgeRetire)
	var deleteAfterDeploy []string

	needNewStaged := decision.Bootstrap || decision.Rotate || opts.ForceRotate
	if needNewStaged {
		if meta.Staged != nil {
			deleteAfterDeploy = append(deleteAfterDeploy, meta.Staged.ID)
			meta.Staged = nil
		}
		kp, rec, err := generateAndStoreKey(store, e, liveConfigIDs(meta), now)
		if err != nil {
			return res, err
		}
		_ = kp
		meta.Staged = rec
		meta.StagedPurgeRetiring = emergencyPurge
		if err := store.SaveECHMeta(e.Name, *meta); err != nil {
			return res, fmt.Errorf("save staged ech metadata: %w", err)
		}
	} else if opts.PurgeRetiring && meta.Staged != nil && !meta.StagedPurgeRetiring {
		emergencyPurge = true
		purgeRetiring = meta.Retiring != nil
		meta.StagedPurgeRetiring = true
		if err := store.SaveECHMeta(e.Name, *meta); err != nil {
			return res, fmt.Errorf("save staged ech purge metadata: %w", err)
		}
	}

	// Determine whether a standby key is needed to populate the previous slot
	// so static server configs like nginx ssl_ech_file stay valid without
	// keeping an expired retiring key on disk or in memory.
	needsStandby := false
	if e.UsesPreviousDeploy() {
		switch {
		case meta.Staged != nil:
			needsStandby = meta.Active == nil || emergencyPurge
		default:
			needsStandby = meta.Retiring == nil || purgeRetiring
		}
	}
	var standbyForDeploy *storage.ECHKeyRecord
	if needsStandby {
		if meta.Standby != nil && recordMatchesConfig(meta.Standby, e) && !keyFilesMissing(store, e.Name, meta.Standby.ID) {
			standbyForDeploy = meta.Standby
		} else {
			if meta.Standby != nil {
				deleteAfterDeploy = append(deleteAfterDeploy, meta.Standby.ID)
			}
			_, rec, err := generateAndStoreKey(store, e, liveConfigIDs(meta), now)
			if err != nil {
				return res, err
			}
			meta.Standby = rec
			standbyForDeploy = rec
			if err := store.SaveECHMeta(e.Name, *meta); err != nil {
				return res, fmt.Errorf("save standby ech metadata: %w", err)
			}
		}
	}

	// Step 1: Deploy to ALL local and remote targets before touching DNS.
	// With NoDeploy, check deploy state instead so two-phase issuer/deployer
	// runs still uphold deploy-before-DNS safety.
	if len(e.Deploys) > 0 {
		mat, err := BuildDeployMaterial(e, store, meta, BuildMaterialOptions{
			DropRetiring: purgeRetiring,
			DropActive:   emergencyPurge,
			Standby:      standbyForDeploy,
		})
		if err != nil {
			return res, fmt.Errorf("ech %q: build deploy material: %w", e.Name, err)
		}
		if opts.NoDeploy {
			if purgeRetiring && meta.Retiring != nil {
				deleteAfterDeploy = append(deleteAfterDeploy, meta.Retiring.ID)
				meta.Retiring = nil
				res.PurgedKey = true
				if err := store.SaveECHMeta(e.Name, *meta); err != nil {
					return res, fmt.Errorf("save ech metadata after retiring purge: %w", err)
				}
			}
			for _, oldID := range deleteAfterDeploy {
				if !isKeyStillReferenced(meta, oldID) {
					_ = store.DeleteECHKeyFiles(e.Name, oldID)
				}
			}
			deleteAfterDeploy = nil
			if meta.Staged != nil {
				deployState, stErr := store.LoadECHDeployState(e.Name)
				if stErr != nil || !deploy.ECHMaterialDeployed(e, deployState, mat) {
					res.DNSHeldBack = true
					fmt.Fprintf(out, "ech %s: dns skipped: staged ECH key not yet deployed to all targets\n", e.Name)
					return res, nil
				}
			}
		} else {
			results, deployErr := deploy.DeployECH(e, store, mat, out, opts.DeployOpts...)
			res.DeployResults = results
			for _, r := range results {
				if len(r.Changed) > 0 {
					res.DeployChanged = true
					break
				}
			}
			if deployErr != nil {
				if meta.Staged != nil {
					res.DNSHeldBack = true
					fmt.Fprintf(out, "ech %s: dns skipped: staged ECH key not yet deployed to all targets\n", e.Name)
				}
				return res, deployErr
			}
			if opts.AfterDeploy != nil && meta.Staged != nil && len(e.DNS) > 0 {
				if err := opts.AfterDeploy(ctx, res); err != nil {
					res.DNSHeldBack = true
					fmt.Fprintf(out, "ech %s: dns skipped: post-deploy reload failed\n", e.Name)
					return res, err
				}
			}
		}
	}

	// All deploy targets succeeded: retire expired keys and delete private keys
	// from canonical state to preserve forward secrecy.
	if purgeRetiring && meta.Retiring != nil {
		deleteAfterDeploy = append(deleteAfterDeploy, meta.Retiring.ID)
		meta.Retiring = nil
		res.PurgedKey = true
		if err := store.SaveECHMeta(e.Name, *meta); err != nil {
			return res, fmt.Errorf("save ech metadata after retiring purge: %w", err)
		}
	}
	for _, oldID := range deleteAfterDeploy {
		if !isKeyStillReferenced(meta, oldID) {
			_ = store.DeleteECHKeyFiles(e.Name, oldID)
		}
	}

	// Step 2: Reconcile DNS (only after every deploy target holds the staged key).
	targetKey := meta.Staged
	if targetKey == nil {
		targetKey = meta.Active
	}
	if targetKey == nil {
		return res, fmt.Errorf("ech %q: no key available after staging", e.Name)
	}

	needDNS := meta.Staged != nil || DNSReconcileReason(e, meta, targetKey.ConfigListB64) != ""
	if needDNS && (len(e.DNS) > 0 || hasStaleReplaceDNS(e, meta)) {
		nextDNS, err := reconcileDNS(ctx, cfg, e, meta.DNS, targetKey.ConfigListB64, now, out, opts.EditorFactory)
		if err != nil {
			return res, err
		}
		meta.DNS = nextDNS
		res.DNSPublished = true
	}

	// Step 3: Promote staged -> active now that deploy and DNS have succeeded.
	if meta.Staged != nil {
		oldActive := meta.Active
		promoted := meta.Staged
		promoted.PublishedAt = now
		meta.Active = promoted
		meta.Staged = nil
		meta.StagedPurgeRetiring = false
		if oldActive != nil {
			if emergencyPurge {
				if meta.Retiring != nil {
					_ = store.DeleteECHKeyFiles(e.Name, meta.Retiring.ID)
					meta.Retiring = nil
				}
				_ = store.DeleteECHKeyFiles(e.Name, oldActive.ID)
				res.PurgedKey = true
			} else {
				if meta.Retiring != nil {
					_ = store.DeleteECHKeyFiles(e.Name, meta.Retiring.ID)
				}
				oldActive.RetireAfter = now.Add(e.Rotate.GracePeriod)
				meta.Retiring = oldActive
				// Retire standby once a real retiring key fills the previous slot.
				if meta.Standby != nil {
					_ = store.DeleteECHKeyFiles(e.Name, meta.Standby.ID)
					meta.Standby = nil
				}
			}
			res.Rotated = true
		} else {
			res.Bootstrapped = true
		}
	}

	if err := store.SaveECHMeta(e.Name, *meta); err != nil {
		return res, fmt.Errorf("save ech metadata: %w", err)
	}
	return res, nil
}

// BuildMaterialOptions controls which key generations are included when
// rendering deploy payloads.
type BuildMaterialOptions struct {
	DropRetiring        bool
	DropActive          bool
	Standby             *storage.ECHKeyRecord
	AllowMissingStandby bool
}

// BuildDeployMaterial renders all deploy file payloads (current, previous,
// config, config-pem, config-b64, json) from stored canonical state.
func BuildDeployMaterial(e *config.ECH, store *storage.Store, meta *storage.ECHMeta, opts BuildMaterialOptions) (deploy.ECHMaterial, error) {
	if meta == nil {
		return deploy.ECHMaterial{}, fmt.Errorf("missing ech metadata")
	}
	curRec := meta.Staged
	if curRec == nil {
		curRec = meta.Active
	}
	if curRec == nil {
		return deploy.ECHMaterial{}, fmt.Errorf("no active or staged ECH key")
	}
	curKP, err := loadKeyPair(store, e.Name, curRec)
	if err != nil {
		return deploy.ECHMaterial{}, fmt.Errorf("load current key %q: %w", curRec.ID, err)
	}
	configList, err := curKP.ConfigList()
	if err != nil {
		return deploy.ECHMaterial{}, err
	}
	configPEM, err := MarshalConfigPEM(configList)
	if err != nil {
		return deploy.ECHMaterial{}, err
	}
	configB64 := []byte(base64.StdEncoding.EncodeToString(configList) + "\n")

	mat := deploy.ECHMaterial{
		Config:    configList,
		ConfigPEM: configPEM,
		ConfigB64: configB64,
	}

	if e.UsesPEMDeploy() {
		curPEM, err := MarshalPEM(curKP)
		if err != nil {
			return deploy.ECHMaterial{}, err
		}
		mat.Current = curPEM
	}

	// Select the previous slot key (for nginx/OpenSSL previous.ech) and the
	// retiring keys for JSON bundles.
	dropActive := opts.DropActive || (meta.Staged != nil && meta.StagedPurgeRetiring)
	dropRetiring := opts.DropRetiring || (meta.Staged != nil && meta.StagedPurgeRetiring)
	var prevRec *storage.ECHKeyRecord
	var jsonRetiring []*KeyPair
	if meta.Staged != nil {
		if meta.Active != nil && !dropActive {
			prevRec = meta.Active
			if activeKP, err := loadKeyPair(store, e.Name, meta.Active); err == nil {
				jsonRetiring = append(jsonRetiring, activeKP)
			}
		}
		if meta.Retiring != nil && !dropRetiring {
			if retKP, err := loadKeyPair(store, e.Name, meta.Retiring); err == nil {
				jsonRetiring = append(jsonRetiring, retKP)
			}
		}
	} else if meta.Retiring != nil && !dropRetiring {
		prevRec = meta.Retiring
		if retKP, err := loadKeyPair(store, e.Name, meta.Retiring); err == nil {
			jsonRetiring = append(jsonRetiring, retKP)
		}
	}
	if prevRec == nil {
		if opts.Standby != nil {
			prevRec = opts.Standby
		} else if meta.Standby != nil {
			prevRec = meta.Standby
		}
	}

	if e.UsesPreviousDeploy() {
		if prevRec == nil {
			if !opts.AllowMissingStandby {
				return deploy.ECHMaterial{}, fmt.Errorf("previous deploy path configured but no retiring or standby ECH key exists")
			}
		} else {
			prevKP, err := loadKeyPair(store, e.Name, prevRec)
			if err != nil {
				return deploy.ECHMaterial{}, fmt.Errorf("load previous key %q: %w", prevRec.ID, err)
			}
			prevPEM, err := MarshalPEM(prevKP)
			if err != nil {
				return deploy.ECHMaterial{}, err
			}
			mat.Previous = prevPEM
		}
	}

	for _, d := range e.Deploys {
		if d.JSON != "" {
			rawJSON, err := MarshalJSONBundle(curKP, jsonRetiring...)
			if err != nil {
				return deploy.ECHMaterial{}, err
			}
			mat.JSON = rawJSON
			break
		}
	}

	return mat, nil
}

// LoadActiveKeyPair loads the active (or staged if not yet promoted) KeyPair.
func LoadActiveKeyPair(store *storage.Store, name string) (*KeyPair, *storage.ECHMeta, error) {
	meta, err := store.LoadECHMeta(name)
	if err != nil {
		return nil, nil, err
	}
	rec := meta.Active
	if rec == nil {
		rec = meta.Staged
	}
	if rec == nil {
		return nil, meta, fmt.Errorf("ech %q has no stored ECH key", name)
	}
	kp, err := loadKeyPair(store, name, rec)
	if err != nil {
		return nil, meta, err
	}
	return kp, meta, nil
}

func loadKeyPair(store *storage.Store, echName string, rec *storage.ECHKeyRecord) (*KeyPair, error) {
	priv, cfgBytes, err := store.ReadECHKeyFiles(echName, rec.ID)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		ConfigID:   rec.ConfigID,
		KEM:        rec.KEM,
		KEMID:      rec.KEMID,
		PublicName: rec.PublicName,
		PrivateKey: priv,
		Config:     cfgBytes,
	}, nil
}

func generateAndStoreKey(store *storage.Store, e *config.ECH, avoid []uint8, now time.Time) (*KeyPair, *storage.ECHKeyRecord, error) {
	suites, err := configuredCipherSuites(e.Key.CipherSuites)
	if err != nil {
		return nil, nil, err
	}
	kp, err := Generate(GenerateParams{
		PublicName:     e.PublicName,
		MaxNameLength:  uint8(e.MaxNameLength),
		KEM:            e.Key.KEM,
		CipherSuites:   suites,
		AvoidConfigIDs: avoid,
	})
	if err != nil {
		return nil, nil, err
	}
	id, err := newKeyID(now)
	if err != nil {
		return nil, nil, err
	}
	if err := store.WriteECHKeyFiles(e.Name, id, kp.PrivateKey, kp.Config); err != nil {
		return nil, nil, err
	}
	b64, err := kp.ConfigListBase64()
	if err != nil {
		return nil, nil, err
	}
	suiteNames := make([]string, len(suites))
	for i, s := range suites {
		suiteNames[i] = FormatCipherSuite(s)
	}
	rec := &storage.ECHKeyRecord{
		ID:            id,
		ConfigID:      kp.ConfigID,
		KEM:           kp.KEM,
		KEMID:         kp.KEMID,
		PublicName:    kp.PublicName,
		MaxNameLength: uint8(e.MaxNameLength),
		CipherSuites:  suiteNames,
		CreatedAt:     now,
		ConfigListB64: b64,
	}
	return kp, rec, nil
}

func configuredCipherSuites(specs []config.ECHCipherSuite) ([]CipherSuite, error) {
	if len(specs) == 0 {
		return DefaultCipherSuites, nil
	}
	out := make([]CipherSuite, len(specs))
	for i, s := range specs {
		kdf, err := ParseKDF(s.KDF)
		if err != nil {
			return nil, err
		}
		aead, err := ParseAEAD(s.AEAD)
		if err != nil {
			return nil, err
		}
		out[i] = CipherSuite{KDF: kdf, AEAD: aead}
	}
	return out, nil
}

func recordMatchesConfig(rec *storage.ECHKeyRecord, e *config.ECH) bool {
	if rec == nil {
		return false
	}
	if rec.PublicName != e.PublicName || int(rec.MaxNameLength) != e.MaxNameLength || rec.KEM != e.Key.KEM {
		return false
	}
	suites, err := configuredCipherSuites(e.Key.CipherSuites)
	if err != nil {
		return false
	}
	want := make([]string, len(suites))
	for i, s := range suites {
		want[i] = FormatCipherSuite(s)
	}
	return slices.Equal(rec.CipherSuites, want)
}

func activeAnchor(rec *storage.ECHKeyRecord) time.Time {
	if !rec.PublishedAt.IsZero() {
		return rec.PublishedAt
	}
	return rec.CreatedAt
}

func keyFilesMissing(store *storage.Store, echName, keyID string) bool {
	if _, _, err := store.ReadECHKeyFiles(echName, keyID); err != nil {
		return true
	}
	return false
}

func liveConfigIDs(meta *storage.ECHMeta) []uint8 {
	if meta == nil {
		return nil
	}
	var ids []uint8
	for _, r := range []*storage.ECHKeyRecord{meta.Staged, meta.Active, meta.Retiring, meta.Standby} {
		if r != nil {
			ids = append(ids, r.ConfigID)
		}
	}
	return ids
}

func isKeyStillReferenced(meta *storage.ECHMeta, id string) bool {
	if meta == nil {
		return false
	}
	for _, r := range []*storage.ECHKeyRecord{meta.Staged, meta.Active, meta.Retiring, meta.Standby} {
		if r != nil && r.ID == id {
			return true
		}
	}
	return false
}

func newKeyID(now time.Time) (string, error) {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(suffix[:]), nil
}
