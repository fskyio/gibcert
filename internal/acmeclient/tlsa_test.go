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
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/renew"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func TestReconcileTLSAUsesStoredMaterialAndCreatesMetadata(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	certFixture := testCertDER(t, "example.com", nil, nil)
	paths := store.CertPaths("example.com")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(paths.Key, certFixture.key); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteSingleCertDER(paths.Cert, certFixture.der, 0o644); err != nil {
		t.Fatal(err)
	}

	pdns := newTLSATestPowerDNS(t, "topsecret")
	srv := httptest.NewServer(pdns)
	t.Cleanup(srv.Close)

	cfg := &config.Config{
		Providers: []*config.Provider{{
			Name:   "powerdns",
			Type:   "dns",
			Driver: "powerdns",
			Fields: map[string][]string{
				"api-url":   {srv.URL},
				"server-id": {"localhost"},
			},
			Secrets: []*config.Secret{{Name: "api-key", Value: "topsecret"}},
		}},
	}
	cert := &config.Certificate{
		Name:  "example.com",
		Names: []string{"example.com"},
		Key:   config.KeySpec{Type: "ecdsa", Curve: "p256"},
		TLSA: &config.TLSASpec{
			Providers:    config.ProviderRoutes{{Provider: "powerdns"}},
			Ports:        []config.TLSAPort{{Port: 443, Protocol: "tcp"}},
			TTL:          60,
			Usage:        3,
			Selector:     1,
			MatchingType: 1,
		},
	}
	cfg.Certificates = []*config.Certificate{cert}

	err := ReconcileTLSA(context.Background(), store, cfg, cert, TLSAReconcileOptions{
		Out: io.Discard,
		Meta: storage.CertMeta{
			Name:       cert.Name,
			Account:    "ca:letsencrypt",
			CA:         "letsencrypt",
			IssuerType: "acme",
			Directory:  "https://acme-v02.api.letsencrypt.org/directory",
		},
	})
	if err != nil {
		t.Fatalf("ReconcileTLSA: %v", err)
	}

	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil {
		t.Fatalf("LoadCertMeta: %v", err)
	}
	if meta.TLSA == nil {
		t.Fatal("TLSA metadata was not saved")
	}
	if got := len(meta.TLSA.Published); got != 2 {
		t.Fatalf("published records got %d, want 2", got)
	}
	if meta.SerialNumber != certFixture.cert.SerialNumber.String() {
		t.Fatalf("serial got %q, want %q", meta.SerialNumber, certFixture.cert.SerialNumber.String())
	}
	if len(meta.Names) != 0 {
		t.Fatalf("names got %v, want the SAN-less leaf's empty SAN list, not configuration", meta.Names)
	}
	if _, err := os.Stat(paths.KeyNext); err != nil {
		t.Fatalf("staged next key was not written: %v", err)
	}

	recs := pdns.records["_443._tcp.example.com.|TLSA"]
	if got := len(recs); got != 2 {
		t.Fatalf("PowerDNS records got %d, want 2", got)
	}
	for _, r := range recs {
		if !strings.HasPrefix(r.Content, "3 1 1 ") {
			t.Fatalf("record content got %q, want TLSA 3 1 1", r.Content)
		}
	}

	// Republishing must keep the names requested for this leaf, so a later
	// configuration change still makes the leaf due.
	meta.Names = []string{"example.com", "old.example.com"}
	if err := store.SaveCertMeta(cert.Name, *meta); err != nil {
		t.Fatal(err)
	}
	cert.Names = []string{"example.com"}
	if err := ReconcileTLSA(context.Background(), store, cfg, cert, TLSAReconcileOptions{Out: io.Discard}); err != nil {
		t.Fatalf("second ReconcileTLSA: %v", err)
	}
	meta, err = store.LoadCertMeta(cert.Name)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(meta.Names, []string{"example.com", "old.example.com"}) {
		t.Fatalf("requested names after reconcile = %v", meta.Names)
	}
}

func TestReconcileTLSANamesOverride(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	certFixture := testCertDER(t, "example.com", nil, nil)
	paths := store.CertPaths("example.com")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(paths.Key, certFixture.key); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteSingleCertDER(paths.Cert, certFixture.der, 0o644); err != nil {
		t.Fatal(err)
	}

	pdns := newTLSATestPowerDNS(t, "topsecret")
	srv := httptest.NewServer(pdns)
	t.Cleanup(srv.Close)

	cfg := &config.Config{
		Providers: []*config.Provider{{
			Name:   "powerdns",
			Type:   "dns",
			Driver: "powerdns",
			Fields: map[string][]string{
				"api-url":   {srv.URL},
				"server-id": {"localhost"},
			},
			Secrets: []*config.Secret{{Name: "api-key", Value: "topsecret"}},
		}},
	}
	cert := &config.Certificate{
		Name:  "example.com",
		Names: []string{"example.com", "www.example.com"},
		Key:   config.KeySpec{Type: "ecdsa", Curve: "p256"},
		TLSA: &config.TLSASpec{
			Providers:    config.ProviderRoutes{{Provider: "powerdns"}},
			Ports:        []config.TLSAPort{{Port: 25, Protocol: "tcp"}},
			Names:        []string{"mail.example.com"},
			TTL:          60,
			Usage:        3,
			Selector:     1,
			MatchingType: 1,
		},
	}
	cfg.Certificates = []*config.Certificate{cert}

	run := func() {
		t.Helper()
		if err := ReconcileTLSA(context.Background(), store, cfg, cert, TLSAReconcileOptions{
			Out: io.Discard,
			Meta: storage.CertMeta{
				Name:       cert.Name,
				Account:    "ca:letsencrypt",
				CA:         "letsencrypt",
				IssuerType: "acme",
				Directory:  "https://acme-v02.api.letsencrypt.org/directory",
			},
		}); err != nil {
			t.Fatalf("ReconcileTLSA: %v", err)
		}
	}

	run()
	if got := len(pdns.records["_25._tcp.mail.example.com.|TLSA"]); got != 2 {
		t.Fatalf("records under mail.example.com got %d, want 2", got)
	}
	if _, ok := pdns.records["_25._tcp.example.com.|TLSA"]; ok {
		t.Fatal("records were published under a certificate name despite names override")
	}
	if _, ok := pdns.records["_25._tcp.www.example.com.|TLSA"]; ok {
		t.Fatal("records were published under www.example.com despite names override")
	}

	// Switching the configured names must remove the previously published
	// records as stale.
	cert.TLSA.Names = []string{"example.com"}
	run()
	if got := len(pdns.records["_25._tcp.example.com.|TLSA"]); got != 2 {
		t.Fatalf("records under example.com got %d, want 2", got)
	}
	if _, ok := pdns.records["_25._tcp.mail.example.com.|TLSA"]; ok {
		t.Fatal("records under the previous name were not removed")
	}
	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil {
		t.Fatal(err)
	}
	if meta.TLSA == nil {
		t.Fatal("TLSA metadata was not saved")
	}
	if got := len(meta.TLSA.Published); got != 2 {
		t.Fatalf("published records got %d, want 2", got)
	}
	for _, rec := range meta.TLSA.Published {
		if rec.Owner != "_25._tcp.example.com." {
			t.Fatalf("published record left under stale owner: %s", rec.Owner)
		}
	}
}

func TestReconcileTLSAKeepsRecordsUnderDifferentlyCasedOwner(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	certFixture := testCertDER(t, "example.com", nil, nil)
	paths := store.CertPaths("example.com")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(paths.Key, certFixture.key); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteSingleCertDER(paths.Cert, certFixture.der, 0o644); err != nil {
		t.Fatal(err)
	}
	pdns := newTLSATestPowerDNS(t, "topsecret")
	srv := httptest.NewServer(pdns)
	t.Cleanup(srv.Close)
	cfg := &config.Config{Providers: []*config.Provider{{
		Name:    "powerdns",
		Type:    "dns",
		Driver:  "powerdns",
		Fields:  map[string][]string{"api-url": {srv.URL}, "server-id": {"localhost"}},
		Secrets: []*config.Secret{{Name: "api-key", Value: "topsecret"}},
	}}}
	cert := &config.Certificate{
		Name:  "example.com",
		Names: []string{"example.com"},
		Key:   config.KeySpec{Type: "ecdsa", Curve: "p256"},
		TLSA: &config.TLSASpec{
			Providers:    config.ProviderRoutes{{Provider: "powerdns"}},
			Ports:        []config.TLSAPort{{Port: 25, Protocol: "tcp"}},
			Names:        []string{"Mail.Example.com"},
			TTL:          60,
			Usage:        3,
			Selector:     1,
			MatchingType: 1,
		},
	}
	cfg.Certificates = []*config.Certificate{cert}
	run := func() {
		t.Helper()
		if err := ReconcileTLSA(context.Background(), store, cfg, cert, TLSAReconcileOptions{Out: io.Discard}); err != nil {
			t.Fatalf("ReconcileTLSA: %v", err)
		}
	}

	run()
	if got := len(pdns.records["_25._tcp.mail.example.com.|TLSA"]); got != 2 {
		t.Fatalf("records under lowercased owner got %d, want 2", got)
	}

	// Metadata written before owners were lowercased can hold any case. The
	// same records must be kept, not removed as stale after republishing.
	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil {
		t.Fatal(err)
	}
	for i := range meta.TLSA.Published {
		meta.TLSA.Published[i].Owner = strings.ToUpper(meta.TLSA.Published[i].Owner)
	}
	if err := store.SaveCertMeta(cert.Name, *meta); err != nil {
		t.Fatal(err)
	}
	pdns.changes = nil
	run()
	for _, change := range pdns.changes {
		if !strings.HasSuffix(change, " _25._tcp.mail.example.com.") || strings.HasPrefix(change, "DELETE") {
			t.Fatalf("unexpected DNS change %q after republishing under differently cased owner", change)
		}
	}
	if got := len(pdns.records["_25._tcp.mail.example.com.|TLSA"]); got != 2 {
		t.Fatalf("records after republish got %d, want 2", got)
	}
	meta, err = store.LoadCertMeta(cert.Name)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range meta.TLSA.Published {
		if rec.Owner != "_25._tcp.mail.example.com." {
			t.Fatalf("published owner got %q, want lowercased owner", rec.Owner)
		}
	}
}

func TestTLSAHelperBranches(t *testing.T) {
	meta := storage.CertMeta{}
	fillTLSAMetaDefaults(&meta, storage.CertMeta{
		Account:    "account",
		CA:         "ca",
		IssuerType: "acme",
		Directory:  "https://ca.example/directory",
	})
	if meta.Account != "account" || meta.CA != "ca" || meta.IssuerType != "acme" || meta.Directory != "https://ca.example/directory" {
		t.Fatalf("fillTLSAMetaDefaults got %#v", meta)
	}
	meta.Account = "kept"
	fillTLSAMetaDefaults(&meta, storage.CertMeta{Account: "default"})
	if meta.Account != "kept" {
		t.Fatalf("fillTLSAMetaDefaults overwrote account: %#v", meta)
	}

	rec := storage.TLSARecord{Owner: "_443._tcp.example.com.", RData: "3 1 1 abc"}
	if !containsTLSA([]storage.TLSARecord{rec}, rec) {
		t.Fatal("containsTLSA did not find existing record")
	}
	if containsTLSA([]storage.TLSARecord{rec}, storage.TLSARecord{Owner: rec.Owner, RData: "3 1 1 def"}) {
		t.Fatal("containsTLSA matched different record data")
	}
	if _, err := newDNSEditor(&config.Provider{Name: "bad", Driver: "manual"}, io.Discard); err == nil {
		t.Fatal("newDNSEditor accepted unsupported driver")
	}
	if err := ReconcileTLSA(context.Background(), storage.New(t.TempDir()), &config.Config{}, &config.Certificate{Name: "no-tlsa"}, TLSAReconcileOptions{}); err == nil {
		t.Fatal("ReconcileTLSA accepted certificate without TLSA block")
	}
}

func TestPickTLSAKey(t *testing.T) {
	now := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)
	cert := &config.Certificate{
		Name: "example.com",
		Key:  config.KeySpec{Type: "ecdsa", Curve: "p256"},
		TLSA: &config.TLSASpec{TTL: 60},
	}

	store := storage.New(t.TempDir())
	paths := store.CertPaths(cert.Name)
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	current := testCertDER(t, "current", nil, nil)
	next := testCertDER(t, "next", nil, nil)
	if err := storage.WriteKey(paths.Key, current.key); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(paths.KeyNext, next.key); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta(cert.Name, storage.CertMeta{
		Name: cert.Name,
		TLSA: &storage.CertTLSAMeta{
			TTL:             60,
			NextPublishedAt: now.Add(-2 * time.Minute),
		},
	}); err != nil {
		t.Fatal(err)
	}
	decision, err := pickTLSAKey(cert, store, now)
	if err != nil {
		t.Fatalf("pickTLSAKey mature staged: %v", err)
	}
	if !decision.StagedKey || decision.ReusedKey || decision.Bootstrap {
		t.Fatalf("mature staged decision got %#v", decision)
	}

	// Changing configured key spec (e.g. p256 -> p384) must not promote a
	// mature staged key of the old algorithm/curve.
	driftedCert := &config.Certificate{
		Name: cert.Name,
		Key:  config.KeySpec{Type: "ecdsa", Curve: "p384"},
		TLSA: cert.TLSA,
	}
	decision, err = pickTLSAKey(driftedCert, store, now)
	if err != nil {
		t.Fatalf("pickTLSAKey drifted spec: %v", err)
	}
	if decision.StagedKey || !decision.ReusedKey || !decision.NextMissing {
		t.Fatalf("drifted staged decision got %#v, want reused+nextMissing", decision)
	}

	if err := store.SaveCertMeta(cert.Name, storage.CertMeta{
		Name: cert.Name,
		TLSA: &storage.CertTLSAMeta{
			TTL:             60,
			NextPublishedAt: now.Add(-30 * time.Second),
		},
	}); err != nil {
		t.Fatal(err)
	}
	decision, err = pickTLSAKey(cert, store, now)
	if err != nil {
		t.Fatalf("pickTLSAKey immature staged: %v", err)
	}
	if !decision.ReusedKey || !decision.NextNotYet || decision.StagedKey {
		t.Fatalf("immature staged decision got %#v", decision)
	}

	if err := os.Remove(paths.KeyNext); err != nil {
		t.Fatal(err)
	}
	decision, err = pickTLSAKey(cert, store, now)
	if err != nil {
		t.Fatalf("pickTLSAKey missing staged: %v", err)
	}
	if !decision.ReusedKey || !decision.NextMissing {
		t.Fatalf("missing staged decision got %#v", decision)
	}

	bootstrapStore := storage.New(t.TempDir())
	decision, err = pickTLSAKey(&config.Certificate{Name: "new", Key: config.KeySpec{Type: "ecdsa"}, TLSA: &config.TLSASpec{TTL: 60}}, bootstrapStore, now)
	if err != nil {
		t.Fatalf("pickTLSAKey bootstrap: %v", err)
	}
	if !decision.Bootstrap || decision.Key == nil {
		t.Fatalf("bootstrap decision got %#v", decision)
	}
}

func TestReadStoredLeafRejectsInvalidPEM(t *testing.T) {
	path := t.TempDir() + "/cert.pem"
	if err := os.WriteFile(path, []byte("not pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readStoredLeaf(path); err == nil {
		t.Fatal("readStoredLeaf accepted invalid PEM")
	}
}

type tlsaTestPowerDNS struct {
	t       *testing.T
	apiKey  string
	zone    string
	broken  bool // fail PATCH requests
	records map[string][]tlsaTestPowerDNSRecord
	changes []string // "CHANGETYPE owner" per patched RRset
	patches int      // PATCH requests received
}

func newTLSATestPowerDNS(t *testing.T, apiKey string) *tlsaTestPowerDNS {
	t.Helper()
	return &tlsaTestPowerDNS{
		t:       t,
		apiKey:  apiKey,
		zone:    "example.com.",
		records: map[string][]tlsaTestPowerDNSRecord{},
	}
}

func (p *tlsaTestPowerDNS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != p.apiKey {
		http.Error(w, "bad api key", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones":
		_ = json.NewEncoder(w).Encode([]map[string]string{{"name": p.zone}})
	case r.URL.Path == "/api/v1/servers/localhost/zones/"+p.zone:
		p.serveZone(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (p *tlsaTestPowerDNS) serveZone(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var rrsets []tlsaTestPowerDNSRRset
		for key, records := range p.records {
			parts := strings.Split(key, "|")
			rrsets = append(rrsets, tlsaTestPowerDNSRRset{
				Name:    parts[0],
				Type:    parts[1],
				Records: records,
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rrsets": rrsets})
	case http.MethodPatch:
		if p.broken {
			http.Error(w, "zone is read-only", http.StatusInternalServerError)
			return
		}
		p.patches++
		var body struct {
			RRsets []tlsaTestPowerDNSRRset `json:"rrsets"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for _, rrset := range body.RRsets {
			key := rrset.Name + "|" + rrset.Type
			p.changes = append(p.changes, rrset.ChangeType+" "+rrset.Name)
			switch rrset.ChangeType {
			case "REPLACE":
				p.records[key] = rrset.Records
			case "DELETE":
				delete(p.records, key)
			default:
				p.t.Fatalf("unexpected changetype %q", rrset.ChangeType)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

type tlsaTestPowerDNSRRset struct {
	Name       string                   `json:"name"`
	Type       string                   `json:"type"`
	TTL        int                      `json:"ttl,omitempty"`
	ChangeType string                   `json:"changetype"`
	Records    []tlsaTestPowerDNSRecord `json:"records,omitempty"`
}

type tlsaTestPowerDNSRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type tlsaBatchFixture struct {
	store *storage.Store
	cfg   *config.Config
	cert  *config.Certificate
	pdns  *tlsaTestPowerDNS
}

func newTLSABatchFixture(t *testing.T, names []string) *tlsaBatchFixture {
	t.Helper()
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	certFixture := testCertDER(t, "example.com", nil, nil)
	paths := store.CertPaths("example.com")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(paths.Key, certFixture.key); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteSingleCertDER(paths.Cert, certFixture.der, 0o644); err != nil {
		t.Fatal(err)
	}
	pdns := newTLSATestPowerDNS(t, "topsecret")
	srv := httptest.NewServer(pdns)
	t.Cleanup(srv.Close)
	cfg := &config.Config{Providers: []*config.Provider{{
		Name:    "powerdns",
		Type:    "dns",
		Driver:  "powerdns",
		Fields:  map[string][]string{"api-url": {srv.URL}, "server-id": {"localhost"}},
		Secrets: []*config.Secret{{Name: "api-key", Value: "topsecret"}},
	}}}
	cert := &config.Certificate{
		Name:  "example.com",
		Names: []string{"example.com"},
		Key:   config.KeySpec{Type: "ecdsa", Curve: "p256"},
		TLSA: &config.TLSASpec{
			Providers:    config.ProviderRoutes{{Provider: "powerdns"}},
			Ports:        []config.TLSAPort{{Port: 25, Protocol: "tcp"}},
			Names:        names,
			TTL:          60,
			Usage:        3,
			Selector:     1,
			MatchingType: 1,
		},
	}
	cfg.Certificates = []*config.Certificate{cert}
	return &tlsaBatchFixture{store: store, cfg: cfg, cert: cert, pdns: pdns}
}

func (f *tlsaBatchFixture) run(t *testing.T, out io.Writer) {
	t.Helper()
	if err := ReconcileTLSA(context.Background(), f.store, f.cfg, f.cert, TLSAReconcileOptions{Out: out}); err != nil {
		t.Fatalf("ReconcileTLSA: %v", err)
	}
}

func TestReconcileTLSASendsOnePatchForPublishAndOneForRemoval(t *testing.T) {
	f := newTLSABatchFixture(t, []string{"a.example.com", "b.example.com"})

	f.run(t, io.Discard)
	if f.pdns.patches != 1 || len(f.pdns.changes) != 2 {
		t.Fatalf("first run: %d patches changing %v, want one patch changing both owners", f.pdns.patches, f.pdns.changes)
	}

	f.cert.TLSA.Names = []string{"a.example.com", "c.example.com"}
	f.pdns.patches, f.pdns.changes = 0, nil
	f.run(t, io.Discard)
	if f.pdns.patches != 2 {
		t.Fatalf("second run sent %d patches (%v), want one to publish and one to remove", f.pdns.patches, f.pdns.changes)
	}
	if _, ok := f.pdns.records["_25._tcp.b.example.com.|TLSA"]; ok {
		t.Fatal("records under the dropped name were not removed")
	}
	for _, owner := range []string{"_25._tcp.a.example.com.|TLSA", "_25._tcp.c.example.com.|TLSA"} {
		if got := len(f.pdns.records[owner]); got != 2 {
			t.Fatalf("%s has %d records, want 2", owner, got)
		}
	}
}

func TestReconcileTLSAFailedStaleBatchKeepsOnlyFailingRecords(t *testing.T) {
	f := newTLSABatchFixture(t, nil)
	f.run(t, io.Discard)

	// One stale record sits in a zone the server has, the other in a zone it
	// does not, which fails the whole batch at planning time.
	removable := storage.TLSARecord{Owner: "_25._tcp.old.example.com.", RData: "3 1 1 aa"}
	orphan := storage.TLSARecord{Owner: "_25._tcp.old.unknown.test.", RData: "3 1 1 aa"}
	f.pdns.records["_25._tcp.old.example.com.|TLSA"] = []tlsaTestPowerDNSRecord{{Content: removable.RData}}
	meta, err := f.store.LoadCertMeta(f.cert.Name)
	if err != nil {
		t.Fatal(err)
	}
	meta.TLSA.Published = append(meta.TLSA.Published, orphan, removable)
	if err := f.store.SaveCertMeta(f.cert.Name, *meta); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	f.run(t, &out)

	if _, ok := f.pdns.records["_25._tcp.old.example.com.|TLSA"]; ok {
		t.Fatal("removable stale record was held back by the failing one")
	}
	meta, err = f.store.LoadCertMeta(f.cert.Name)
	if err != nil {
		t.Fatal(err)
	}
	var keptOrphan, keptRemovable bool
	for _, rec := range meta.TLSA.Published {
		keptOrphan = keptOrphan || rec == orphan
		keptRemovable = keptRemovable || rec == removable
	}
	if !keptOrphan || keptRemovable {
		t.Fatalf("published = %+v, want the unremovable record kept and the removed one dropped", meta.TLSA.Published)
	}
	if got := out.String(); !strings.Contains(got, "retrying individually") || !strings.Contains(got, "remove stale tlsa _25._tcp.old.unknown.test.") {
		t.Fatalf("output missing removal warnings:\n%s", got)
	}
}

// newTLSARoutesFixture extends the batch fixture with a provider named second
// that serves example.net, next to the default one serving example.com.
func newTLSARoutesFixture(t *testing.T) (*tlsaBatchFixture, *tlsaTestPowerDNS) {
	t.Helper()
	f := newTLSABatchFixture(t, []string{"mx.example.com", "mx.example.net"})
	second := newTLSATestPowerDNS(t, "topsecret")
	second.zone = "example.net."
	srv := httptest.NewServer(second)
	t.Cleanup(srv.Close)
	f.cfg.Providers = append(f.cfg.Providers, &config.Provider{
		Name:    "second",
		Type:    "dns",
		Driver:  "powerdns",
		Fields:  map[string][]string{"api-url": {srv.URL}, "server-id": {"localhost"}},
		Secrets: []*config.Secret{{Name: "api-key", Value: "topsecret"}},
	})
	f.cert.TLSA.Providers = config.ProviderRoutes{
		{Provider: "powerdns"},
		{Provider: "second", Domains: []string{"example.net"}},
	}
	return f, second
}

func (p *tlsaTestPowerDNS) wantOwners(t *testing.T, want ...string) {
	t.Helper()
	got := map[string]int{}
	for key, records := range p.records {
		got[key] = len(records)
	}
	expected := map[string]int{}
	for _, owner := range want {
		expected[owner+"|TLSA"] = 2
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("zone %s holds %v, want %v", p.zone, got, expected)
	}
}

func TestReconcileTLSARoutesOwnersToProviders(t *testing.T) {
	f, second := newTLSARoutesFixture(t)
	f.run(t, io.Discard)
	f.pdns.wantOwners(t, "_25._tcp.mx.example.com.")
	second.wantOwners(t, "_25._tcp.mx.example.net.")

	// Dropping a name together with its route leaves only the metadata to tell
	// which provider holds the stale records.
	f.cert.TLSA.Names = []string{"mx.example.com"}
	f.cert.TLSA.Providers = f.cert.TLSA.Providers[:1]
	f.run(t, io.Discard)
	f.pdns.wantOwners(t, "_25._tcp.mx.example.com.")
	second.wantOwners(t)
	if reason := renew.TLSAReconcileReason(f.cert, f.store); reason != "" {
		t.Fatalf("records still need reconciling: %s", reason)
	}
}

func TestReconcileTLSAStopsTrackingRecordsOfRemovedProvider(t *testing.T) {
	for name, routes := range map[string]config.ProviderRoutes{
		"no route left":          {{Provider: "powerdns", Domains: []string{"example.com"}}},
		"default lacks the zone": {{Provider: "powerdns"}},
	} {
		t.Run(name, func(t *testing.T) {
			f, second := newTLSARoutesFixture(t)
			f.run(t, io.Discard)

			f.cfg.Providers = f.cfg.Providers[:1]
			f.cert.TLSA.Names = []string{"mx.example.com"}
			f.cert.TLSA.Providers = routes
			var warnings []string
			if err := ReconcileTLSA(context.Background(), f.store, f.cfg, f.cert, TLSAReconcileOptions{
				Warn: func(msg string) { warnings = append(warnings, msg) },
			}); err != nil {
				t.Fatalf("ReconcileTLSA: %v", err)
			}
			second.wantOwners(t, "_25._tcp.mx.example.net.")
			if len(warnings) != 2 {
				t.Fatalf("got warnings %q, want one per abandoned record", warnings)
			}
			for i, rec := range second.records["_25._tcp.mx.example.net.|TLSA"] {
				if !strings.Contains(warnings[i], "_25._tcp.mx.example.net. IN TLSA "+rec.Content) {
					t.Fatalf("warning %q does not name record %q", warnings[i], rec.Content)
				}
				if !strings.Contains(warnings[i], `provider "second"`) {
					t.Fatalf("warning %q does not name removed provider", warnings[i])
				}
			}
			if reason := renew.TLSAReconcileReason(f.cert, f.store); reason != "" {
				t.Fatalf("abandoned records still need reconciling: %s", reason)
			}
		})
	}
}

// Renaming a provider block must neither delete the records it published nor
// orphan them.
func TestReconcileTLSAFollowsRenamedProvider(t *testing.T) {
	f := newTLSABatchFixture(t, []string{"a.example.com", "b.example.com"})
	f.run(t, io.Discard)

	f.cfg.Providers[0].Name = "renamed"
	f.cert.TLSA.Providers = config.ProviderRoutes{{Provider: "renamed"}}
	f.cert.TLSA.Names = []string{"a.example.com"}
	f.run(t, io.Discard)
	f.pdns.wantOwners(t, "_25._tcp.a.example.com.")
}

func TestReconcileTLSAChecksEveryProviderBeforePublishing(t *testing.T) {
	f, _ := newTLSARoutesFixture(t)
	f.cfg.Providers[1].Driver = "manual"
	err := ReconcileTLSA(context.Background(), f.store, f.cfg, f.cert, TLSAReconcileOptions{Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), `"second"`) {
		t.Fatalf("ReconcileTLSA error = %v, want it to name the unusable provider", err)
	}
	f.pdns.wantOwners(t)
}

// The staged key may only start maturing once its record is at every provider.
func TestReconcileTLSAPartialPublishDoesNotStartMaturing(t *testing.T) {
	f, second := newTLSARoutesFixture(t)
	f.pdns.broken = true
	var out bytes.Buffer
	err := ReconcileTLSA(context.Background(), f.store, f.cfg, f.cert, TLSAReconcileOptions{Out: &out})
	if err == nil || !strings.Contains(err.Error(), `"powerdns"`) {
		t.Fatalf("ReconcileTLSA error = %v, want it to name the failing provider", err)
	}
	if strings.Contains(out.String(), "_25._tcp.mx.example.net.") {
		t.Fatalf("output logged publish for unattempted provider:\n%s", out.String())
	}
	second.wantOwners(t)

	f.pdns.broken = false
	second.broken = true
	err = ReconcileTLSA(context.Background(), f.store, f.cfg, f.cert, TLSAReconcileOptions{Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), `"second"`) {
		t.Fatalf("ReconcileTLSA error = %v, want it to name the failing provider", err)
	}
	if meta, err := f.store.LoadCertMeta(f.cert.Name); err == nil && meta.TLSA != nil {
		t.Fatalf("partial publish was recorded: %+v", meta.TLSA)
	}

	second.broken = false
	f.run(t, io.Discard)
	f.pdns.wantOwners(t, "_25._tcp.mx.example.com.")
	second.wantOwners(t, "_25._tcp.mx.example.net.")
}

func TestMLDSACSRChainValidationAndTLSANextKeyMigration(t *testing.T) {
	store := storage.New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	paths := store.CertPaths("pqc.example")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Verify CSR creation and validateIssuedChain work end-to-end with ML-DSA.
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := storage.GenerateKey(config.KeySpec{Type: "mldsa65"})
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := makeCSR(leafKey, []string{"pqc.example"})
	if err != nil {
		t.Fatalf("makeCSR(mldsa65): %v", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR CheckSignature: %v", err)
	}

	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test mldsa CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "pqc.example"},
		DNSNames:     []string{"pqc.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateIssuedChain([][]byte{leafDER, caDER}, leafKey, []string{"pqc.example"}, now); err != nil {
		t.Fatalf("validateIssuedChain(mldsa): %v", err)
	}

	// Verify TLSA SPKI hash works for ML-DSA and loadOrGenerateNextKey replaces
	// a staged key when the configured key type changes.
	oldNext, err := storage.GenerateKey(config.KeySpec{Type: "ecdsa", Curve: "p256"})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteKey(paths.KeyNext, oldNext); err != nil {
		t.Fatal(err)
	}
	nextKey, existed, err := loadOrGenerateNextKey(paths, config.KeySpec{Type: "mldsa65"})
	if err != nil {
		t.Fatalf("loadOrGenerateNextKey: %v", err)
	}
	if existed {
		t.Fatal("loadOrGenerateNextKey reused mismatched P-256 staged key")
	}
	if !storage.KeyMatchesSpec(nextKey.Public(), config.KeySpec{Type: "mldsa65"}) {
		t.Fatalf("regenerated next key has type %T, want ML-DSA-65", nextKey.Public())
	}
	rdata, err := tlsaValue(&config.TLSASpec{Usage: 3, Selector: 1, MatchingType: 1}, nextKey.Public())
	if err != nil {
		t.Fatalf("tlsaValue(mldsa65): %v", err)
	}
	if !strings.HasPrefix(rdata, "3 1 1 ") {
		t.Fatalf("tlsaValue = %q, want 3 1 1 ...", rdata)
	}
}
