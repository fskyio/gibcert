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

package acmeclient

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// TLSAKeyDecision describes the pre-issue key choice for a TLSA-managed
// certificate.
type TLSAKeyDecision struct {
	Key         crypto.Signer
	StagedKey   bool
	ReusedKey   bool
	NextNotYet  bool
	NextMissing bool
	Bootstrap   bool
}

type TLSAReconcileOptions struct {
	Out  io.Writer
	Meta storage.CertMeta
	// Warn is used as described for IssueOptions.Warn.
	Warn func(msg string)
}

// ReconcileTLSA republishes TLSA records for already stored canonical
// certificate material without placing a new ACME order.
func ReconcileTLSA(ctx context.Context, store *storage.Store, cfg *config.Config, cert *config.Certificate, opts TLSAReconcileOptions) error {
	if cert.TLSA == nil {
		return fmt.Errorf("certificate %q has no tlsa block", cert.Name)
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	paths := store.CertPaths(cert.Name)
	certKey, err := storage.ReadKey(paths.Key)
	if err != nil {
		return fmt.Errorf("read canonical privkey: %w", err)
	}
	leaf, err := readStoredLeaf(paths.Cert)
	if err != nil {
		return fmt.Errorf("read canonical cert: %w", err)
	}

	meta := opts.Meta
	if existing, err := store.LoadCertMeta(cert.Name); err == nil {
		meta = *existing
		fillTLSAMetaDefaults(&meta, opts.Meta)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load cert metadata: %w", err)
	}
	meta.Name = cert.Name
	describeLeaf(&meta, leaf)
	if meta.IssuedAt.IsZero() {
		meta.IssuedAt = time.Now().UTC()
	}

	tlsaMeta, err := reconcileTLSA(ctx, store, cfg, cert, certKey, out, opts.Warn)
	if err != nil {
		return err
	}
	meta.TLSA = tlsaMeta
	if err := store.SaveCertMeta(cert.Name, meta); err != nil {
		return fmt.Errorf("write cert metadata: %w", err)
	}
	fmt.Fprintf(out, "tlsa reconciled: %s\n", cert.Name)
	return nil
}

func fillTLSAMetaDefaults(meta *storage.CertMeta, defaults storage.CertMeta) {
	if meta.Account == "" {
		meta.Account = defaults.Account
	}
	if meta.CA == "" {
		meta.CA = defaults.CA
	}
	if meta.IssuerType == "" {
		meta.IssuerType = defaults.IssuerType
	}
	if meta.Directory == "" {
		meta.Directory = defaults.Directory
	}
}

// describeLeaf makes meta describe the stored leaf, if it is incomplete or left
// over from another one.
func describeLeaf(meta *storage.CertMeta, leaf *x509.Certificate) {
	serial := leaf.SerialNumber.String()
	if meta.SerialNumber != "" && meta.SerialNumber != serial {
		meta.RevokedAt, meta.RevocationReason, meta.RetireKey = nil, "", false
		meta.Profile, meta.CertificateURL, meta.ChainURL, meta.ValidForSeconds = nil, "", "", 0
	}
	// Names records what was requested for this leaf and lets the renewal
	// decision tolerate SANs the CA added. This must not claim that the current
	// configuration was requested; without a record for this leaf, record its
	// actual SANs.
	if meta.SerialNumber != serial || len(meta.Names) == 0 {
		meta.Names = leafNames(leaf)
		meta.SerialNumber = serial
	}
	meta.NotBefore = leaf.NotBefore
	meta.NotAfter = leaf.NotAfter
}

// leafNames lists a leaf's DNS and IP SANs in certificate order.
func leafNames(leaf *x509.Certificate) []string {
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

func readStoredLeaf(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("no PEM certificate in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// SelectTLSAKey chooses the key for the next issuance of a TLSA-managed
// certificate and reports the choice to out. With newKey the pre-publish wait
// is bypassed: it only warns and returns an empty decision, leaving key
// generation to the caller.
func SelectTLSAKey(cert *config.Certificate, store *storage.Store, newKey bool, out io.Writer, now time.Time) (TLSAKeyDecision, error) {
	if newKey {
		fmt.Fprintf(out, "%s: warning: --new-key forces a fresh key without the TLSA pre-publish wait; DANE clients with cached records may fail until TTL expires\n", cert.Name)
		return TLSAKeyDecision{}, nil
	}
	d, err := pickTLSAKey(cert, store, now)
	if err != nil {
		return TLSAKeyDecision{}, err
	}
	switch {
	case d.StagedKey:
		fmt.Fprintf(out, "%s: rotating to pre-published next key\n", cert.Name)
	case d.NextNotYet:
		fmt.Fprintf(out, "%s: next-key TLSA not yet matured, reusing current key this cycle\n", cert.Name)
	case d.NextMissing && d.ReusedKey:
		fmt.Fprintf(out, "%s: no staged next key, reusing current key (will pre-publish a new next key)\n", cert.Name)
	case d.Bootstrap:
		fmt.Fprintf(out, "%s: TLSA bootstrap (no prior key)\n", cert.Name)
	}
	return d, nil
}

// pickTLSAKey selects the cert key to use for a TLSA-managed cert. It prefers
// a staged next-key whose TLSA was pre-published more than TTL ago, falls back
// to the current live key, and finally generates a new key on bootstrap.
func pickTLSAKey(cert *config.Certificate, store *storage.Store, now time.Time) (TLSAKeyDecision, error) {
	paths := store.CertPaths(cert.Name)
	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return TLSAKeyDecision{}, fmt.Errorf("load cert metadata: %w", err)
	}

	stagedKey, stagedErr := storage.ReadKey(paths.KeyNext)
	if stagedErr != nil && !errors.Is(stagedErr, os.ErrNotExist) {
		return TLSAKeyDecision{}, fmt.Errorf("read staged next key: %w", stagedErr)
	}
	stagedMature := false
	if stagedKey != nil && storage.KeyMatchesSpec(stagedKey.Public(), cert.Key) && meta != nil && meta.TLSA != nil && !meta.TLSA.NextPublishedAt.IsZero() {
		ttl := time.Duration(meta.TLSA.TTL) * time.Second
		if ttl <= 0 {
			ttl = time.Duration(cert.TLSA.TTL) * time.Second
		}
		stagedMature = now.Sub(meta.TLSA.NextPublishedAt) >= ttl
	}

	if stagedKey != nil && stagedMature {
		return TLSAKeyDecision{Key: stagedKey, StagedKey: true}, nil
	}

	current, currentErr := storage.ReadKey(paths.Key)
	if currentErr != nil && !errors.Is(currentErr, os.ErrNotExist) {
		return TLSAKeyDecision{}, fmt.Errorf("read existing cert key: %w", currentErr)
	}
	if current != nil {
		stagedMatches := stagedKey != nil && storage.KeyMatchesSpec(stagedKey.Public(), cert.Key)
		return TLSAKeyDecision{
			Key:         current,
			ReusedKey:   true,
			NextNotYet:  stagedMatches && !stagedMature,
			NextMissing: !stagedMatches,
		}, nil
	}

	fresh, err := storage.GenerateKey(cert.Key)
	if err != nil {
		return TLSAKeyDecision{}, fmt.Errorf("generate cert key: %w", err)
	}
	return TLSAKeyDecision{Key: fresh, Bootstrap: true}, nil
}

// reconcileTLSA publishes the current and next-key TLSA records under the
// configured names (defaulting to the certificate names), removes any
// previously published records that no longer match, generates a new staged
// next key if needed, and returns the updated TLSA metadata. The caller saves
// it as part of the cert metadata.
func reconcileTLSA(ctx context.Context, store *storage.Store, cfg *config.Config, cert *config.Certificate, currentKey crypto.Signer, out io.Writer, warn func(string)) (*storage.CertTLSAMeta, error) {
	spec := cert.TLSA
	if spec == nil {
		return nil, nil
	}
	if warn == nil {
		warn = func(msg string) { fmt.Fprintf(out, "warning: %s\n", msg) }
	}

	editors := map[string]challenge.DNSEditor{}
	editorFor := func(name string) (challenge.DNSEditor, error) {
		if editor := editors[name]; editor != nil {
			return editor, nil
		}
		if name == "" {
			return nil, errors.New("tlsa: no provider covers the name")
		}
		provider := findProvider(cfg, name)
		if provider == nil {
			return nil, fmt.Errorf("tlsa: provider %q not found", name)
		}
		editor, err := newDNSEditor(provider, out)
		if err != nil {
			return nil, fmt.Errorf("tlsa: provider %q: %w", name, err)
		}
		if err := challenge.EnsureEditorSupports(ctx, editor, "TLSA", "rrset.patch"); err != nil {
			return nil, fmt.Errorf("tlsa: provider %q: %w", name, err)
		}
		editors[name] = editor
		return editor, nil
	}
	// Check every provider before any of them changes.
	owners := cert.TLSAOwners()
	for _, owner := range owners {
		if _, err := editorFor(spec.Providers.For(owner)); err != nil {
			return nil, err
		}
	}

	currentValue, err := tlsaValue(spec, currentKey.Public())
	if err != nil {
		return nil, err
	}

	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var previous *storage.CertTLSAMeta
	if meta != nil {
		previous = meta.TLSA
	}

	paths := store.CertPaths(cert.Name)
	nextKey, nextExisted, err := loadOrGenerateNextKey(paths, cert.Key)
	if err != nil {
		return nil, err
	}
	nextValue, err := tlsaValue(spec, nextKey.Public())
	if err != nil {
		return nil, err
	}

	desired := composeDesiredTLSA(spec.Providers, owners, []string{currentValue, nextValue})

	for _, batch := range batchTLSA(desired, func(rec storage.TLSARecord) string { return rec.Provider }) {
		for _, rec := range batch.records {
			fmt.Fprintf(out, "tlsa publish: %s IN TLSA %s\n", rec.Owner, rec.RData)
		}
		if err := challenge.ApplyEdits(ctx, editors[batch.provider], tlsaEditOps(batch.records, spec.TTL, false)); err != nil {
			return nil, fmt.Errorf("publish tlsa via provider %q: %w", batch.provider, err)
		}
	}

	published := append([]storage.TLSARecord(nil), desired...)
	if previous != nil {
		var stale []storage.TLSARecord
		for _, old := range previous.Published {
			if !containsTLSA(desired, old) {
				stale = append(stale, old)
			}
		}
		removeFailed := func(rec storage.TLSARecord, err error) {
			publisher := rec.Provider
			if publisher == "" {
				publisher = spec.Providers.For(rec.Owner)
			}
			if findProvider(cfg, publisher) != nil {
				fmt.Fprintf(out, "warning: remove stale tlsa %s: %v (will retry)\n", rec.Owner, err)
				published = append(published, rec)
				return
			}
			// Without its publisher the record may never become removable, and
			// tracking it would leave every later run with unfinished work.
			providerDesc := "the provider that published it"
			if rec.Provider != "" {
				providerDesc = fmt.Sprintf("provider %q that published it", rec.Provider)
			}
			warn(fmt.Sprintf("stale record %s IN TLSA %s was not removed and is no longer tracked, because %s is not configured; remove it by hand (%v)", rec.Owner, rec.RData, providerDesc, err))
		}
		for _, batch := range batchTLSA(stale, func(rec storage.TLSARecord) string { return staleTLSAProvider(cfg, spec.Providers, rec) }) {
			for _, old := range batch.records {
				fmt.Fprintf(out, "tlsa remove stale: %s IN TLSA %s\n", old.Owner, old.RData)
			}
			// Removal runs after publication and is not fatal.
			editor, err := editorFor(batch.provider)
			if err != nil {
				for _, old := range batch.records {
					removeFailed(old, err)
				}
				continue
			}
			// A batch can fail as a whole, so on failure retry record by
			// record: only the records that still fail stay listed for the next
			// run, and one bad record cannot hold back the rest. Removal is
			// idempotent, so retrying is harmless.
			if err := challenge.ApplyEdits(ctx, editor, tlsaEditOps(batch.records, spec.TTL, true)); err != nil {
				fmt.Fprintf(out, "warning: batched stale tlsa removal failed: %v; retrying individually\n", err)
				for _, old := range batch.records {
					if err := challenge.ApplyEdits(ctx, editor, tlsaEditOps([]storage.TLSARecord{old}, spec.TTL, true)); err != nil {
						removeFailed(old, err)
					}
				}
			}
		}
	}

	nextPublishedAt := time.Now().UTC()
	if previous != nil && previous.NextValue == nextValue && !previous.NextPublishedAt.IsZero() && nextExisted {
		nextPublishedAt = previous.NextPublishedAt
	}

	return &storage.CertTLSAMeta{
		Usage:           spec.Usage,
		Selector:        spec.Selector,
		MatchingType:    spec.MatchingType,
		TTL:             spec.TTL,
		Ports:           portsToStorage(spec.Ports),
		CurrentValue:    currentValue,
		NextValue:       nextValue,
		NextPublishedAt: nextPublishedAt,
		Published:       published,
	}, nil
}

func tlsaEditOps(records []storage.TLSARecord, ttl int, remove bool) []challenge.EditOp {
	ops := make([]challenge.EditOp, len(records))
	for i, rec := range records {
		ops[i] = challenge.EditOp{Remove: remove, EditRequest: challenge.EditRequest{
			Owner:      rec.Owner,
			RecordType: "TLSA",
			RData:      rec.RData,
			TTL:        ttl,
		}}
	}
	return ops
}

func loadOrGenerateNextKey(paths storage.CertPaths, spec config.KeySpec) (crypto.Signer, bool, error) {
	k, err := storage.ReadKey(paths.KeyNext)
	if err == nil && storage.KeyMatchesSpec(k.Public(), spec) {
		return k, true, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read staged next key: %w", err)
	}
	fresh, err := storage.GenerateKey(spec)
	if err != nil {
		return nil, false, fmt.Errorf("generate staged next key: %w", err)
	}
	if err := storage.WriteKey(paths.KeyNext, fresh); err != nil {
		return nil, false, fmt.Errorf("write staged next key: %w", err)
	}
	return fresh, false, nil
}

func tlsaValue(spec *config.TLSASpec, pub crypto.PublicKey) (string, error) {
	data, err := challenge.SPKIHash(pub, spec.MatchingType)
	if err != nil {
		return "", err
	}
	return challenge.TLSARData(spec.Usage, spec.Selector, spec.MatchingType, data), nil
}

func composeDesiredTLSA(routes config.ProviderRoutes, owners []string, values []string) []storage.TLSARecord {
	var out []storage.TLSARecord
	for _, owner := range owners {
		provider := routes.For(owner)
		for _, v := range values {
			out = append(out, storage.TLSARecord{Owner: owner, RData: v, Provider: provider})
		}
	}
	return out
}

// staleTLSAProvider names the provider that removes rec: the one that published
// it while that is still configured, otherwise the one now routed for its
// owner. It returns "" when there is neither.
func staleTLSAProvider(cfg *config.Config, routes config.ProviderRoutes, rec storage.TLSARecord) string {
	if rec.Provider != "" && findProvider(cfg, rec.Provider) != nil {
		return rec.Provider
	}
	return routes.For(rec.Owner)
}

type tlsaBatch struct {
	provider string
	records  []storage.TLSARecord
}

// batchTLSA groups records by provider, keeping their order.
func batchTLSA(records []storage.TLSARecord, providerOf func(storage.TLSARecord) string) []tlsaBatch {
	var batches []tlsaBatch
	for _, rec := range records {
		provider := providerOf(rec)
		i := slices.IndexFunc(batches, func(b tlsaBatch) bool { return b.provider == provider })
		if i < 0 {
			i = len(batches)
			batches = append(batches, tlsaBatch{provider: provider})
		}
		batches[i].records = append(batches[i].records, rec)
	}
	return batches
}

// containsTLSA reports whether set holds rec. Owner names compare
// case-insensitively, as in DNS, so records stored under a differently cased
// owner are never removed as stale right after being republished. Providers are
// not compared: a renamed provider block still serves the same zone, where
// removing the record would undo its publication.
func containsTLSA(set []storage.TLSARecord, rec storage.TLSARecord) bool {
	for _, r := range set {
		if strings.EqualFold(r.Owner, rec.Owner) && r.RData == rec.RData {
			return true
		}
	}
	return false
}

func portsToStorage(p []config.TLSAPort) []storage.TLSAPort {
	out := make([]storage.TLSAPort, len(p))
	for i, x := range p {
		out[i] = storage.TLSAPort{Port: x.Port, Protocol: x.Protocol}
	}
	return out
}

func newDNSEditor(p *config.Provider, out io.Writer) (challenge.DNSEditor, error) {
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
