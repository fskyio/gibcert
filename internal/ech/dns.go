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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

const echPatchConflictAttempts = 5

// DNSReconcileReason reports why the published ECH DNS records for e do not
// match the configured DNS blocks or targetConfigListB64, or "" when current.
func DNSReconcileReason(e *config.ECH, meta *storage.ECHMeta, targetConfigListB64 string) string {
	if len(e.DNS) == 0 {
		if hasStaleReplaceDNS(e, meta) {
			return "stale ECH DNS records remain from removed dns blocks"
		}
		return ""
	}
	if meta == nil || len(meta.DNS) == 0 {
		return "ECH DNS records not published"
	}
	if targetConfigListB64 == "" {
		return "ECH DNS records not published"
	}
	if hasStaleReplaceDNS(e, meta) {
		return "published ECH DNS owners differ from configuration"
	}
	byTarget := make(map[string]storage.ECHDNSMeta, len(meta.DNS))
	for _, m := range meta.DNS {
		byTarget[m.Target] = m
	}
	for _, d := range e.DNS {
		prev, ok := byTarget[d.Name]
		if !ok {
			return fmt.Sprintf("ECH DNS target %q not published", d.Name)
		}
		if prev.Provider != d.Provider || prev.Mode != d.Mode || prev.Type != d.RecordType() {
			return fmt.Sprintf("ECH DNS target %q configuration differs", d.Name)
		}
		if prev.ConfigListB64 != targetConfigListB64 {
			return fmt.Sprintf("ECH DNS target %q advertises a different ECHConfig", d.Name)
		}
		wantOwners := d.Owners()
		haveOwners := make([]string, 0, len(prev.Published))
		for _, rec := range prev.Published {
			haveOwners = append(haveOwners, strings.ToLower(rec.Owner))
		}
		slices.Sort(haveOwners)
		sortedWant := append([]string(nil), wantOwners...)
		slices.Sort(sortedWant)
		if !slices.Equal(sortedWant, haveOwners) {
			return fmt.Sprintf("ECH DNS target %q owners differ from configuration", d.Name)
		}
		if d.Mode == "replace" {
			wantRData, err := buildReplaceRData(d, targetConfigListB64)
			if err != nil {
				return fmt.Sprintf("ECH DNS target %q invalid: %v", d.Name, err)
			}
			for _, rec := range prev.Published {
				if rec.RData != wantRData || !echDNSTTLMatches(rec, d.TTL) {
					return fmt.Sprintf("ECH DNS target %q parameters differ from configuration", d.Name)
				}
			}
		} else if d.TTL > 0 {
			for _, rec := range prev.Published {
				if !echDNSTTLMatches(rec, d.TTL) {
					return fmt.Sprintf("ECH DNS target %q TTL differs from configuration", d.Name)
				}
			}
		}
	}
	return ""
}

// echDNSTTLMatches compares the configured TTL against the recorded TTL,
// preferring RequestedTTL when recorded so a provider-clamped effective TTL
// does not cause endless reconciliation loops.
func echDNSTTLMatches(rec storage.ECHDNSRecord, wantTTL int) bool {
	if wantTTL <= 0 {
		return true
	}
	if rec.RequestedTTL > 0 {
		return rec.RequestedTTL == wantTTL
	}
	return rec.TTL == wantTTL
}

func hasStaleReplaceDNS(e *config.ECH, meta *storage.ECHMeta) bool {
	if meta == nil {
		return false
	}
	active := configuredDNSOwnerSet(e)
	for _, dm := range meta.DNS {
		for _, rec := range dm.Published {
			if rec.Mode != "replace" {
				continue
			}
			key := strings.ToLower(rec.Owner) + "|" + strings.ToUpper(rec.Type)
			if !active[key] {
				return true
			}
		}
	}
	return false
}

func configuredDNSOwnerSet(e *config.ECH) map[string]bool {
	set := make(map[string]bool)
	for _, d := range e.DNS {
		recType := d.RecordType()
		for _, owner := range d.Owners() {
			set[strings.ToLower(owner)+"|"+recType] = true
		}
	}
	return set
}

func buildReplaceRData(d *config.ECHDNS, configListB64 string) (string, error) {
	echBytes, err := base64.StdEncoding.DecodeString(configListB64)
	if err != nil {
		return "", fmt.Errorf("decode ECHConfigList: %w", err)
	}
	port := uint16(0)
	if d.Port > 0 && (d.RecordType() == "SVCB" || d.Port != 443) {
		port = uint16(d.Port)
	}
	return challenge.BuildSVCBRecord(challenge.SVCBBuildSpec{
		Priority:      uint16(d.Priority),
		Target:        d.Target,
		ALPN:          d.ALPN,
		NoDefaultALPN: d.NoDefaultALPN,
		Port:          port,
		IPv4Hints:     d.IPv4Hints,
		IPv6Hints:     d.IPv6Hints,
		ECH:           echBytes,
	})
}

func reconcileDNS(
	ctx context.Context,
	cfg *config.Config,
	e *config.ECH,
	prevMeta []storage.ECHDNSMeta,
	configListB64 string,
	now time.Time,
	out io.Writer,
	editorFactory func(*config.Provider, io.Writer) (challenge.DNSEditor, error),
) ([]storage.ECHDNSMeta, error) {
	if editorFactory == nil {
		editorFactory = defaultDNSEditor
	}
	echBytes, err := base64.StdEncoding.DecodeString(configListB64)
	if err != nil {
		return nil, fmt.Errorf("decode ECHConfigList: %w", err)
	}

	activeOwners := configuredDNSOwnerSet(e)
	prevByTarget := make(map[string]storage.ECHDNSMeta, len(prevMeta))
	for _, m := range prevMeta {
		prevByTarget[m.Target] = m
	}

	nextMeta := make([]storage.ECHDNSMeta, 0, len(e.DNS))
	for _, d := range e.DNS {
		provider := findProvider(cfg, d.Provider)
		if provider == nil {
			return nil, fmt.Errorf("ech %q dns %q: provider %q not found", e.Name, d.Name, d.Provider)
		}
		editor, err := editorFactory(provider, out)
		if err != nil {
			return nil, fmt.Errorf("ech %q dns %q: %w", e.Name, d.Name, err)
		}
		recType := d.RecordType()
		requiredOps := []string{"rrset.replace"}
		if d.Mode == "patch" {
			requiredOps = append(requiredOps, "rrset.get")
		}
		if err := challenge.EnsureEditorSupports(ctx, editor, recType, requiredOps...); err != nil {
			return nil, fmt.Errorf("ech %q dns %q: provider %q: %w", e.Name, d.Name, d.Provider, err)
		}
		replacer, ok := editor.(challenge.RRSetReplacer)
		if !ok {
			return nil, fmt.Errorf("ech %q dns %q: provider %q does not support RRset replacement", e.Name, d.Name, d.Provider)
		}

		var published []storage.ECHDNSRecord
		switch d.Mode {
		case "replace":
			rdata, err := buildReplaceRData(d, configListB64)
			if err != nil {
				return nil, fmt.Errorf("ech %q dns %q: %w", e.Name, d.Name, err)
			}
			owners := d.Owners()
			ops := make([]challenge.RRSetReplaceOp, 0, len(owners))
			for _, owner := range owners {
				fmt.Fprintf(out, "ech dns replace: %s IN %s %s\n", owner, recType, rdata)
				ops = append(ops, challenge.RRSetReplaceOp{
					RRSet: challenge.RRSet{
						Owner: owner,
						Type:  recType,
						TTL:   d.TTL,
						RData: []string{rdata},
					},
					Options: challenge.ReplaceOptions{TTLPolicy: "exact"},
				})
			}
			// Remove stale replace-mode owners belonging to this target in the same batch.
			var stale []storage.ECHDNSRecord
			if prev, ok := prevByTarget[d.Name]; ok && prev.Provider == d.Provider {
				for _, old := range prev.Published {
					if old.Mode != "replace" {
						continue
					}
					key := strings.ToLower(old.Owner) + "|" + strings.ToUpper(old.Type)
					if activeOwners[key] {
						continue
					}
					fmt.Fprintf(out, "ech dns remove stale: %s IN %s\n", old.Owner, old.Type)
					stale = append(stale, old)
					ops = append(ops, challenge.RRSetReplaceOp{
						RRSet: challenge.RRSet{Owner: old.Owner, Type: old.Type},
					})
				}
			}
			ttls, err := challenge.ReplaceRRSets(ctx, replacer, ops)
			if err != nil {
				return nil, fmt.Errorf("ech %q dns %q: publish %s: %w", e.Name, d.Name, recType, err)
			}
			for i, owner := range owners {
				effTTL := d.TTL
				if i < len(ttls) && ttls[i] > 0 {
					effTTL = ttls[i]
				}
				if time.Duration(effTTL)*time.Second >= e.Rotate.GracePeriod {
					fmt.Fprintf(out, "warning: ech %q dns %q: effective TTL %ds for %s is >= rotate.grace-period (%s)\n",
						e.Name, d.Name, effTTL, owner, e.Rotate.GracePeriod)
				}
				published = append(published, storage.ECHDNSRecord{
					Owner:        owner,
					Type:         recType,
					Mode:         "replace",
					RData:        rdata,
					TTL:          effTTL,
					RequestedTTL: d.TTL,
				})
			}
			_ = stale

		case "patch":
			reader, ok := editor.(challenge.RRSetReader)
			if !ok {
				return nil, fmt.Errorf("ech %q dns %q: provider %q does not support reading RRsets for mode patch", e.Name, d.Name, d.Provider)
			}
			for _, owner := range d.Owners() {
				rec, err := patchOwnerECH(ctx, reader, replacer, e, d, owner, recType, echBytes, out)
				if err != nil {
					return nil, err
				}
				published = append(published, rec)
			}
		default:
			return nil, fmt.Errorf("ech %q dns %q: unsupported mode %q", e.Name, d.Name, d.Mode)
		}

		nextMeta = append(nextMeta, storage.ECHDNSMeta{
			Target:        d.Name,
			Provider:      d.Provider,
			Mode:          d.Mode,
			Type:          recType,
			ConfigListB64: configListB64,
			PublishedAt:   now,
			Published:     published,
		})
	}

	// Best-effort cleanup of stale replace-mode records from removed dns blocks
	// or dns blocks that switched providers.
	currentTargets := make(map[string]*config.ECHDNS, len(e.DNS))
	for _, d := range e.DNS {
		currentTargets[d.Name] = d
	}
	for _, oldMeta := range prevMeta {
		if cur, ok := currentTargets[oldMeta.Target]; ok && cur.Provider == oldMeta.Provider && cur.Mode == "replace" {
			continue
		}
		var stale []storage.ECHDNSRecord
		for _, rec := range oldMeta.Published {
			if rec.Mode != "replace" {
				continue
			}
			key := strings.ToLower(rec.Owner) + "|" + strings.ToUpper(rec.Type)
			if !activeOwners[key] {
				stale = append(stale, rec)
			}
		}
		if len(stale) == 0 {
			continue
		}
		provider := findProvider(cfg, oldMeta.Provider)
		if provider == nil {
			continue
		}
		editor, err := editorFactory(provider, out)
		if err != nil {
			fmt.Fprintf(out, "warning: ech %q: cleanup stale dns records via %q: %v\n", e.Name, oldMeta.Provider, err)
			continue
		}
		replacer, ok := editor.(challenge.RRSetReplacer)
		if !ok {
			continue
		}
		var retained []storage.ECHDNSRecord
		for _, rec := range stale {
			fmt.Fprintf(out, "ech dns remove stale: %s IN %s\n", rec.Owner, rec.Type)
			if _, err := replacer.ReplaceRRSet(ctx, challenge.RRSet{Owner: rec.Owner, Type: rec.Type}, challenge.ReplaceOptions{}); err != nil {
				fmt.Fprintf(out, "warning: ech %q: remove stale %s %s: %v (will retry)\n", e.Name, rec.Owner, rec.Type, err)
				retained = append(retained, rec)
			}
		}
		if len(retained) > 0 {
			oldMeta.Published = retained
			nextMeta = append(nextMeta, oldMeta)
		}
	}

	return nextMeta, nil
}

func patchOwnerECH(
	ctx context.Context,
	reader challenge.RRSetReader,
	replacer challenge.RRSetReplacer,
	e *config.ECH,
	d *config.ECHDNS,
	owner, recType string,
	echBytes []byte,
	out io.Writer,
) (storage.ECHDNSRecord, error) {
	for attempt := 0; attempt < echPatchConflictAttempts; attempt++ {
		cur, err := reader.GetRRSet(ctx, owner, recType)
		if err != nil {
			return storage.ECHDNSRecord{}, fmt.Errorf("ech %q dns %q: read %s %s: %w", e.Name, d.Name, owner, recType, err)
		}
		if !cur.Exists || len(cur.RData) == 0 {
			return storage.ECHDNSRecord{}, fmt.Errorf("ech %q dns %q: %s %s does not exist (mode patch requires an existing record)", e.Name, d.Name, owner, recType)
		}
		patched := make([]string, 0, len(cur.RData))
		serviceCount := 0
		aliasCount := 0
		for _, member := range cur.RData {
			updated, isAlias, err := challenge.PatchSVCBECH(member, echBytes)
			if err != nil {
				return storage.ECHDNSRecord{}, fmt.Errorf("ech %q dns %q: parse %s %s: %w", e.Name, d.Name, owner, recType, err)
			}
			if isAlias {
				aliasCount++
				patched = append(patched, member)
				continue
			}
			serviceCount++
			patched = append(patched, updated)
		}
		if serviceCount == 0 {
			return storage.ECHDNSRecord{}, fmt.Errorf("ech %q dns %q: %s %s has only AliasMode records (priority 0); manage the alias target instead", e.Name, d.Name, owner, recType)
		}
		_ = aliasCount

		ttl := d.TTL
		ttlPolicy := "exact"
		if ttl <= 0 {
			ttl = cur.TTL
			ttlPolicy = ""
		}
		if ttl > 0 && time.Duration(ttl)*time.Second >= e.Rotate.GracePeriod {
			return storage.ECHDNSRecord{}, fmt.Errorf("ech %q dns %q: existing %s %s TTL (%ds) is >= rotate.grace-period (%s); lower the record TTL, set dns.ttl, or increase rotate.grace-period",
				e.Name, d.Name, owner, recType, ttl, e.Rotate.GracePeriod)
		}

		fmt.Fprintf(out, "ech dns patch: %s IN %s (%d record(s))\n", owner, recType, serviceCount)
		effTTL, err := replacer.ReplaceRRSet(ctx, challenge.RRSet{
			Owner: owner,
			Type:  recType,
			TTL:   ttl,
			RData: patched,
		}, challenge.ReplaceOptions{
			IfRevision: cur.Revision,
			TTLPolicy:  ttlPolicy,
		})
		if errors.Is(err, challenge.ErrConflict) {
			continue
		}
		if err != nil {
			return storage.ECHDNSRecord{}, fmt.Errorf("ech %q dns %q: patch %s %s: %w", e.Name, d.Name, owner, recType, err)
		}
		if effTTL <= 0 {
			effTTL = ttl
		}
		if effTTL > 0 && time.Duration(effTTL)*time.Second >= e.Rotate.GracePeriod {
			fmt.Fprintf(out, "warning: ech %q dns %q: effective TTL %ds for %s is >= rotate.grace-period (%s)\n",
				e.Name, d.Name, effTTL, owner, e.Rotate.GracePeriod)
		}
		return storage.ECHDNSRecord{
			Owner:        owner,
			Type:         recType,
			Mode:         "patch",
			RData:        strings.Join(patched, "\n"),
			TTL:          effTTL,
			RequestedTTL: d.TTL,
		}, nil
	}
	return storage.ECHDNSRecord{}, fmt.Errorf("ech %q dns %q: patch %s %s conflicted %d times", e.Name, d.Name, owner, recType, echPatchConflictAttempts)
}

func findProvider(cfg *config.Config, name string) *config.Provider {
	if cfg == nil {
		return nil
	}
	for _, p := range cfg.Providers {
		if p.Name == name {
			return p
		}
	}
	return nil
}

func defaultDNSEditor(p *config.Provider, out io.Writer) (challenge.DNSEditor, error) {
	switch p.Driver {
	case "exec":
		return &challenge.DNSExec{Provider: p, Out: out}, nil
	case "rfc2136", "nsupdate":
		return &challenge.DNSNSUpdate{Provider: p, Out: out}, nil
	case "powerdns", "pdns":
		return &challenge.DNSPowerDNS{Provider: p, Out: out}, nil
	}
	return nil, fmt.Errorf("dns driver %q does not support persistent record edits", p.Driver)
}
