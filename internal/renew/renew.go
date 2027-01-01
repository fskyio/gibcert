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

package renew

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/localca"
	"gitfield.org/fsky/gibcert/internal/storage"
)

const DefaultBeforeExpiry = 30 * 24 * time.Hour

type Decision struct {
	Due       bool
	Reason    string
	NotBefore time.Time
	NotAfter  time.Time
}

// ShouldRenew is the shared currentness decision for plan, apply, renew and
// status commands. SAN or known issuer drift makes even an unexpired leaf due.
func ShouldRenew(cfg *config.Config, cert *config.Certificate, store *storage.Store, now time.Time) Decision {
	c, err := LoadLeaf(cert, store)
	if err != nil {
		return Decision{Due: true, Reason: "certificate missing or unreadable"}
	}
	d := Decision{Reason: "certificate still valid", NotBefore: c.NotBefore, NotAfter: c.NotAfter}
	// Other errors are not decisive: without root, the key is unreadable.
	switch _, err := store.ReadCertMaterial(cert.Name); {
	case errors.Is(err, storage.ErrMaterialMismatch):
		d.Due, d.Reason = true, "stored certificate files do not belong together"
		return d
	case errors.Is(err, os.ErrNotExist):
		d.Due, d.Reason = true, "stored certificate files incomplete"
		return d
	}
	meta, _ := store.LoadCertMeta(cert.Name)
	if meta.Revoked(c.SerialNumber.String()) {
		d.Due, d.Reason = true, "certificate revoked"
		return d
	}
	if !namesCurrent(cert.Names, meta, c) {
		d.Due, d.Reason = true, "certificate names differ from configuration"
		return d
	}
	if issuerChanged(cfg, cert, meta, c) {
		d.Due, d.Reason = true, "certificate issuer differs from configuration"
		return d
	}
	if profileChanged(cfg, cert, meta, c) {
		d.Due, d.Reason = true, "certificate profile differs from configuration"
		return d
	}
	if keyChanged(cert, meta, c, store, now) {
		d.Due, d.Reason = true, "certificate key differs from configuration"
		return d
	}

	before := RenewalWindow(cert, c.NotBefore, c.NotAfter)
	if !c.NotAfter.After(now) {
		return Decision{Due: true, Reason: "certificate expired", NotBefore: c.NotBefore, NotAfter: c.NotAfter}
	}
	if !c.NotAfter.After(now.Add(before)) {
		return Decision{Due: true, Reason: "certificate inside renewal window", NotBefore: c.NotBefore, NotAfter: c.NotAfter}
	}
	if ca, ok, _ := config.LocalCAForCertificate(cfg, cert); ok {
		status := localca.CheckCA(ca, store, now)
		if !status.Ready {
			d.Due, d.Reason = true, status.Reason
			return d
		}
		if issuedLocally(meta, c) {
			if !status.Signed(c) {
				d.Due, d.Reason = true, "certificate not signed by the current local CA"
				return d
			}
			if meta.ValidForSeconds != 0 && meta.ValidForSeconds != int64(config.EffectiveValidFor(cert)/time.Second) {
				d.Due, d.Reason = true, "certificate validity differs from configuration"
				return d
			}
		}
	}

	// ACME Renewal Information can pull renewal earlier than the expiry-based
	// window. Read the cached suggestion best-effort; absence or errors leave
	// the expiry-based decision untouched.
	if meta != nil {
		d = ApplyARI(d, meta.ARI, c.SerialNumber.String(), now)
	}
	return d
}

// profileChanged reports whether the leaf was requested with another ACME
// profile than its CA would be asked for now. After a failover that is the CA
// which issued it, not the primary one. A profile that was never recorded is no
// reason to replace anything.
func profileChanged(cfg *config.Config, cert *config.Certificate, meta *storage.CertMeta, leaf *x509.Certificate) bool {
	return meta != nil && meta.Profile != nil && meta.SerialNumber == leaf.SerialNumber.String() &&
		*meta.Profile != config.EffectiveProfile(cfg, cert, meta.CA)
}

// issuedLocally reports whether meta records that a local CA signed leaf.
// Imported certificates are not replaced for being signed by something else.
func issuedLocally(meta *storage.CertMeta, leaf *x509.Certificate) bool {
	return meta != nil && (meta.SerialNumber == "" || meta.SerialNumber == leaf.SerialNumber.String()) &&
		(meta.IssuerType == "local" || (meta.IssuerType == "" && strings.HasPrefix(meta.Directory, "local:")))
}

// ChainReconcileReason reports why another one of the chains its CA offers
// should be stored for a current certificate, or "" if the stored one is right.
// That takes no new certificate, only a download. Callers check ShouldRenew
// first; issuing a due certificate selects its chain itself. For certificates
// whose URL is not known, a changed preference waits for their next renewal.
func ChainReconcileReason(cert *config.Certificate, store *storage.Store) string {
	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil || meta.CertificateURL == "" {
		return ""
	}
	leaf, err := LoadLeaf(cert, store)
	if err != nil || meta.SerialNumber != leaf.SerialNumber.String() {
		return ""
	}
	if cert.PreferredChain == "" {
		if meta.ChainURL != meta.CertificateURL {
			return "stored chain is not the default, but no preferred-chain is configured"
		}
		return ""
	}
	fullchain, err := os.ReadFile(store.CertPaths(cert.Name).Fullchain)
	if err != nil || ChainMatches(storage.DecodeCerts(fullchain), cert.PreferredChain) {
		return ""
	}
	return fmt.Sprintf("stored chain does not match preferred-chain %q", cert.PreferredChain)
}

// ChainMatches reports whether the last certificate of a DER chain has the
// preferred name as its subject or issuer.
func ChainMatches(chain [][]byte, preferred string) bool {
	if len(chain) == 0 {
		return false
	}
	cert, err := x509.ParseCertificate(chain[len(chain)-1])
	if err != nil {
		return false
	}
	for _, name := range []string{
		cert.Subject.CommonName,
		cert.Subject.String(),
		cert.Issuer.CommonName,
		cert.Issuer.String(),
	} {
		if name == preferred {
			return true
		}
	}
	return false
}

// TLSAReconcileReason reports why the TLSA records published for a current
// certificate no longer match its configuration or stored key, or "" when they
// match. Records are stale when a configured (port, name) owner has none
// published, when records remain under an owner that is no longer configured,
// or when none of them covers the stored canonical key (a key rollover whose
// publication failed). Callers check ShouldRenew first; issuing a due
// certificate reconciles its TLSA records itself.
func TLSAReconcileReason(cert *config.Certificate, store *storage.Store) string {
	if cert.TLSA == nil {
		return ""
	}
	meta, err := store.LoadCertMeta(cert.Name)
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return "certificate metadata unreadable"
	case err != nil || meta.TLSA == nil:
		return "TLSA records not published"
	}
	want := map[string]bool{}
	for _, owner := range cert.TLSAOwners() {
		want[owner] = true
	}
	have := map[string]bool{}
	for _, rec := range meta.TLSA.Published {
		have[strings.ToLower(rec.Owner)] = true
	}
	if !maps.Equal(want, have) {
		return "published TLSA owners differ from configuration"
	}
	wantUsage, wantSelector, wantMatching := cert.TLSA.Usage, cert.TLSA.Selector, cert.TLSA.MatchingType
	if wantUsage == 0 && wantSelector == 0 && wantMatching == 0 {
		wantUsage, wantSelector, wantMatching = 3, 1, 1
	}
	if (meta.TLSA.Usage != 0 && meta.TLSA.Usage != wantUsage) ||
		(meta.TLSA.Selector != 0 && meta.TLSA.Selector != wantSelector) ||
		(meta.TLSA.MatchingType != 0 && meta.TLSA.MatchingType != wantMatching) {
		return "published TLSA parameters differ from configuration"
	}
	if cert.TLSA.TTL > 0 && meta.TLSA.TTL > 0 && meta.TLSA.TTL != cert.TLSA.TTL {
		return "published TLSA TTL differs from configuration"
	}
	if hasStaleTLSARecords(cert, meta.TLSA) {
		return "stale TLSA records pending removal"
	}
	if StoredKeyTLSAUnpublished(cert, store) {
		return "stored key TLSA not published"
	}
	if reason := stagedNextKeyTLSAUnready(cert, store); reason != "" {
		return reason
	}
	return ""
}

func hasStaleTLSARecords(cert *config.Certificate, tm *storage.CertTLSAMeta) bool {
	if tm == nil || tm.CurrentValue == "" {
		return false
	}
	allowed := map[string]bool{tm.CurrentValue: true}
	if tm.NextValue != "" {
		allowed[tm.NextValue] = true
	}
	for _, rec := range tm.Published {
		if !allowed[rec.RData] {
			return true
		}
	}
	return false
}

func stagedNextKeyTLSAUnready(cert *config.Certificate, store *storage.Store) string {
	paths := store.CertPaths(cert.Name)
	nextKey, err := storage.ReadKey(paths.KeyNext)
	if err == nil {
		if !storage.KeyMatchesSpec(nextKey.Public(), cert.Key) {
			return "staged next key differs from configuration"
		}
		return ""
	}
	if errors.Is(err, os.ErrNotExist) {
		if leaf, lerr := readLeaf(paths.Cert); lerr == nil && !storage.KeyMatchesSpec(leaf.PublicKey, cert.Key) {
			return "staged next key missing for configured key type"
		}
	}
	return ""
}

// StoredKeyTLSAUnpublished reports whether deploying cert's stored material
// would put a key in service that its TLSA records are known not to cover:
// gibcert has published TLSA records for cert, yet none of them matches the
// stored canonical key, as after a key rollover whose publication failed.
// Without TLSA metadata (first publication, or state from before TLSA
// tracking) or when the key or metadata cannot be read, it reports false and
// the deploy itself decides.
func StoredKeyTLSAUnpublished(cert *config.Certificate, store *storage.Store) bool {
	if cert.TLSA == nil {
		return false
	}
	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil || meta.TLSA == nil || len(meta.TLSA.Published) == 0 {
		return false
	}
	key, err := storage.ReadKey(store.CertPaths(cert.Name).Key)
	if err != nil {
		return false
	}
	hash, err := challenge.SPKIHash(key.Public(), meta.TLSA.MatchingType)
	if err != nil {
		return false
	}
	value := challenge.TLSARData(meta.TLSA.Usage, meta.TLSA.Selector, meta.TLSA.MatchingType, hash)
	for _, rec := range meta.TLSA.Published {
		if rec.RData == value {
			return false
		}
	}
	return true
}

// nameKey is the comparison form of a certificate name: DNS names compare
// case-insensitively and literally (wildcards are not hostname patterns), IPv4
// and IPv6 spellings use net.IP's canonical form.
type nameKey struct {
	value string
	ip    bool
}

func keyOf(name string) nameKey {
	if ip := net.ParseIP(name); ip != nil {
		return nameKey{value: ip.String(), ip: true}
	}
	return nameKey{value: strings.ToLower(name)}
}

func nameSet(names []string) map[nameKey]bool {
	set := make(map[nameKey]bool, len(names))
	for _, name := range names {
		set[keyOf(name)] = true
	}
	return set
}

// leafSANs returns the leaf's SAN set; CommonName is never consulted.
func leafSANs(leaf *x509.Certificate) map[nameKey]bool {
	set := make(map[nameKey]bool, len(leaf.DNSNames)+len(leaf.IPAddresses))
	for _, name := range leaf.DNSNames {
		set[nameKey{value: strings.ToLower(name)}] = true
	}
	for _, ip := range leaf.IPAddresses {
		set[nameKey{value: ip.String(), ip: true}] = true
	}
	return set
}

// MissingSAN returns the first of names that the leaf does not list literally
// among its SANs. A wildcard SAN never stands in for a hostname. Issuance
// validation and the currentness decision share this rule.
func MissingSAN(leaf *x509.Certificate, names []string) (string, bool) {
	sans := leafSANs(leaf)
	for _, name := range names {
		if !sans[keyOf(name)] {
			return name, true
		}
	}
	return "", false
}

// namesCurrent reports whether the stored leaf still matches the configured
// names. When metadata records the names requested for this exact leaf, SANs
// the CA added on its own are tolerated: the configured set must equal the
// requested set and the leaf must list every configured name. Without such a
// record (missing or stale metadata) the leaf SAN set must equal the
// configured set.
func namesCurrent(names []string, meta *storage.CertMeta, leaf *x509.Certificate) bool {
	want := nameSet(names)
	if meta != nil && len(meta.Names) > 0 && meta.SerialNumber == leaf.SerialNumber.String() {
		_, missing := MissingSAN(leaf, names)
		return !missing && maps.Equal(want, nameSet(meta.Names))
	}
	return maps.Equal(want, leafSANs(leaf))
}

func issuerChanged(cfg *config.Config, cert *config.Certificate, meta *storage.CertMeta, leaf *x509.Certificate) bool {
	// Imported, incomplete or stale metadata cannot establish issuer ownership.
	// Legacy records with a complete account/directory or local directory still
	// identify their issuer without requiring newer optional metadata fields.
	if meta == nil || (meta.SerialNumber != "" && meta.SerialNumber != leaf.SerialNumber.String()) {
		return false
	}
	issuerType := meta.IssuerType
	if issuerType == "" {
		if strings.HasPrefix(meta.Directory, "local:") {
			issuerType = "local"
		} else if meta.Account != "" && meta.Directory != "" {
			issuerType = "acme"
		}
	}
	storedCA := meta.CA
	switch issuerType {
	case "local":
		if storedCA == "" && strings.HasPrefix(meta.Directory, "local:") {
			storedCA = strings.TrimPrefix(meta.Directory, "local:")
		}
		if storedCA == "" {
			return false
		}
	case "acme":
		if meta.Account == "" || meta.Directory == "" {
			return false
		}
	default:
		return false
	}
	ca, local, err := config.LocalCAForCertificate(cfg, cert)
	if err != nil {
		return false
	}
	if local {
		return issuerType != "local" || storedCA != ca.Name ||
			(meta.Directory != "" && meta.Directory != localca.Directory(ca.Name))
	}
	issuers, err := config.ACMEIssuersForCertificate(cfg, cert)
	if err != nil {
		return false
	}
	for i, account := range issuers {
		if issuerType != "acme" || meta.Directory != account.Directory || (meta.CA != "" && meta.CA != account.CA) {
			continue
		}
		// v0.1.0 and v0.2.0 recorded the primary account name even when a
		// failover issuer issued the certificate; its directory and CA still
		// identify that failover.
		if meta.Account == account.Name || (i > 0 && meta.Account == issuers[0].Name) {
			return false
		}
	}
	return true
}

func keyChanged(cert *config.Certificate, meta *storage.CertMeta, leaf *x509.Certificate, store *storage.Store, now time.Time) bool {
	if storage.KeyMatchesSpec(leaf.PublicKey, cert.Key) {
		return false
	}
	// Do not replace an imported certificate merely because the config leaves
	// key settings at their implicit default; an explicit key setting still
	// triggers replacement.
	explicitKey := cert.Key.Type != "" || cert.Key.Curve != "" || cert.Key.Bits != 0
	if !explicitKey && meta != nil && meta.IssuerType == "imported" {
		return false
	}
	// For TLSA-managed certificates with published records, wait until a
	// staged next key matching the new key spec has matured in DNS before
	// rotating the certificate to it.
	if cert.TLSA != nil && meta != nil && meta.TLSA != nil && len(meta.TLSA.Published) > 0 {
		stagedKey, err := storage.ReadKey(store.CertPaths(cert.Name).KeyNext)
		if err != nil || !storage.KeyMatchesSpec(stagedKey.Public(), cert.Key) {
			return false
		}
		if meta.TLSA.NextPublishedAt.IsZero() {
			return false
		}
		ttl := time.Duration(meta.TLSA.TTL) * time.Second
		if ttl <= 0 {
			ttl = time.Duration(cert.TLSA.TTL) * time.Second
		}
		return now.Sub(meta.TLSA.NextPublishedAt) >= ttl
	}
	return true
}

// RenewalWindow returns the configured renewal window, or a lifetime-aware
// default when before-expiry is unset. The dynamic default is one third of the
// certificate lifetime, capped at the historical 30 day default.
func RenewalWindow(cert *config.Certificate, notBefore, notAfter time.Time) time.Duration {
	if cert.Renew.BeforeExpiry != 0 {
		return cert.Renew.BeforeExpiry
	}
	lifetime := notAfter.Sub(notBefore)
	if lifetime <= 0 {
		return DefaultBeforeExpiry
	}
	if byLifetime := lifetime / 3; byLifetime < DefaultBeforeExpiry {
		return byLifetime
	}
	return DefaultBeforeExpiry
}

// ApplyARI overlays cached ACME Renewal Information (RFC 9773) onto a base
// renewal decision. It can only make renewal due earlier, never later: a base
// decision that is already due is returned unchanged. The cached info is
// ignored if it is absent, belongs to a different leaf (serial mismatch), or
// carries no suggested window. When the server's selected time within the
// window has arrived, renewal becomes due.
func ApplyARI(base Decision, ari *storage.CertARI, leafSerial string, now time.Time) Decision {
	if base.Due || ari == nil {
		return base
	}
	if ari.Serial != "" && ari.Serial != leafSerial {
		return base
	}
	if ari.SelectedTime.IsZero() {
		return base
	}
	if !now.Before(ari.SelectedTime) {
		return Decision{
			Due:       true,
			Reason:    "ACME renewal information suggests renewal",
			NotBefore: base.NotBefore,
			NotAfter:  base.NotAfter,
		}
	}
	return base
}

func LoadLeaf(cert *config.Certificate, store *storage.Store) (*x509.Certificate, error) {
	return readLeaf(store.CertPaths(cert.Name).Cert)
}

func readLeaf(path string) (*x509.Certificate, error) {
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
