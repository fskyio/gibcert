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

package plan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/deploy"
	"gitfield.org/fsky/gibcert/internal/ech"
	"gitfield.org/fsky/gibcert/internal/storage"
)

func TestComputePlansMissingState(t *testing.T) {
	store := storage.New(t.TempDir())
	cfg := testConfig(t.TempDir())

	pl, err := Compute(cfg, store, time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"account letsencrypt:register:account metadata missing",
		"certificate example.com:issue:certificate missing or unreadable",
		"deploy example.com/local:pending:certificate material not stored yet",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
}

func TestComputeNoChanges(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(root)
	if err := store.SaveAccountMeta("letsencrypt", storage.AccountMeta{
		URL:       "https://example.invalid/acct/1",
		Email:     "admin@example.com",
		Directory: "https://example.invalid/directory",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	certPEM, keyPEM := makeCertPEM(t, time.Now().Add(-time.Hour), time.Now().Add(45*24*time.Hour))
	paths := store.CertPaths("example.com")
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{paths.Cert, certPEM, 0o644},
		{paths.Fullchain, certPEM, 0o644},
		{paths.Key, keyPEM, 0o600},
		{cfg.Certificates[0].Deploys[0].Fullchain, certPEM, 0o600},
		{cfg.Certificates[0].Deploys[0].Key, keyPEM, 0o600},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, f.data, f.mode); err != nil {
			t.Fatal(err)
		}
	}

	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	if !pl.Empty() {
		t.Fatalf("got actions:\n%s", renderActions(pl.Actions))
	}
}

func TestComputePlansBeforeAndAfterDeployHooks(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(root)
	cfg.Certificates[0].Deploys[0].Before = "systemctl stop service"
	cfg.Certificates[0].Deploys[0].After = "systemctl reload service"
	if err := store.SaveAccountMeta("letsencrypt", storage.AccountMeta{
		URL:       "https://example.invalid/acct/1",
		Email:     "admin@example.com",
		Directory: "https://example.invalid/directory",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	certPEM, keyPEM := makeCertPEM(t, time.Now().Add(-time.Hour), time.Now().Add(45*24*time.Hour))
	paths := store.CertPaths("example.com")
	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{paths.Cert, certPEM, 0o644},
		{paths.Fullchain, certPEM, 0o644},
		{paths.Key, keyPEM, 0o600},
		{cfg.Certificates[0].Deploys[0].Fullchain, []byte("old"), 0o600},
		{cfg.Certificates[0].Deploys[0].Key, keyPEM, 0o600},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, f.data, f.mode); err != nil {
			t.Fatal(err)
		}
	}

	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"hook example.com/local:run:before deploy",
		"deploy example.com/local:update:fullchain update",
		"hook example.com/local:run:after deploy",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
}

func TestComputeReportsOrphanCertificateState(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(store.CertDir("old.example.com"), 0o755); err != nil {
		t.Fatal(err)
	}

	pl, err := Compute(testConfig(root), store, time.Now())
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	got := renderActions(pl.Actions)
	want := "orphan certificate old.example.com:review:local state exists but certificate is not configured"
	if !strings.Contains(got, want) {
		t.Fatalf("actions:\n%s\nmissing %q", got, want)
	}
}

func TestComputePlansImplicitACMEAccount(t *testing.T) {
	store := storage.New(t.TempDir())
	cfg := &config.Config{
		Certificates: []*config.Certificate{{
			Name:  "example.com",
			CA:    "letsencrypt",
			Names: []string{"example.com"},
			Deploys: []*config.Deploy{{
				Name: "local",
				Cert: "/tmp/example.com.pem",
			}},
		}},
	}

	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"account letsencrypt:register:implicit ACME account metadata missing",
		"certificate example.com:issue:certificate missing or unreadable",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
}

func TestComputePlansLocalCAAndSigning(t *testing.T) {
	store := storage.New(t.TempDir())
	cfg := &config.Config{
		CAs: []*config.CA{{
			Name: "dev",
			Type: "local",
		}},
		Certificates: []*config.Certificate{{
			Name:  "localhost",
			CA:    "dev",
			Names: []string{"localhost"},
			Deploys: []*config.Deploy{{
				Name: "local",
				Cert: "/tmp/localhost.pem",
			}},
		}},
	}

	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"ca dev:create:local CA certificate missing or unreadable",
		"certificate localhost:sign:certificate missing or unreadable",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
}

func testConfig(root string) *config.Config {
	return &config.Config{
		Accounts: []*config.Account{{
			Name:      "letsencrypt",
			Directory: "https://example.invalid/directory",
			Email:     "admin@example.com",
		}},
		Certificates: []*config.Certificate{{
			Name:    "example.com",
			Account: "letsencrypt",
			Names:   []string{"example.com"},
			Renew:   config.RenewSpec{BeforeExpiry: 30 * 24 * time.Hour},
			Deploys: []*config.Deploy{{
				Name:      "local",
				Fullchain: filepath.Join(root, "deploy", "fullchain.pem"),
				Key:       filepath.Join(root, "deploy", "privkey.pem"),
				Mode:      modePtr(0o600),
			}},
		}},
	}
}

func modePtr(mode os.FileMode) *os.FileMode {
	return &mode
}

func makeCertPEM(t *testing.T, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: bigOne(),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err = storage.EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return storage.EncodeCerts(der), keyPEM
}

func bigOne() *big.Int {
	return big.NewInt(1)
}

func renderActions(actions []Action) string {
	var b strings.Builder
	for _, a := range actions {
		b.WriteString(a.Subject)
		b.WriteByte(':')
		b.WriteString(a.Verb)
		b.WriteByte(':')
		b.WriteString(a.Detail)
		b.WriteByte('\n')
	}
	return b.String()
}

func saveRemoteRecords(t *testing.T, cfg *config.Config, store *storage.Store, failures ...storage.CertDeployFailure) {
	t.Helper()
	req, err := deploy.NewRequest("example.com", cfg.Certificates[0].Deploys[1], deploy.Material{
		Fullchain: mustRead(t, store.CertPaths("example.com").Fullchain),
		Key:       mustRead(t, store.CertPaths("example.com").Key),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta("example.com", storage.CertMeta{
		Name: "example.com", Deploys: deploy.RequestRecords(req, "web1", time.Now()), DeployFailures: failures,
	}); err != nil {
		t.Fatal(err)
	}
}

// remoteFixture returns a config with a local target and a remote target on
// host web1, and a store holding current material when stored is true.
func remoteFixture(t *testing.T, stored bool) (*config.Config, *storage.Store, []byte) {
	t.Helper()
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(root)
	cfg.Hosts = []*config.Host{{Name: "web1", Address: "web1.example.net"}}
	cfg.Certificates[0].Deploys = append(cfg.Certificates[0].Deploys, &config.Deploy{
		Name:      "nginx",
		Hosts:     []string{"web1"},
		Fullchain: "/etc/nginx/fullchain.pem",
		Key:       "/etc/nginx/privkey.pem",
		Before:    "systemctl stop nginx",
		After:     "systemctl start nginx",
	})
	if err := store.SaveAccountMeta("letsencrypt", storage.AccountMeta{
		URL: "https://example.invalid/acct/1", Email: "admin@example.com",
		Directory: "https://example.invalid/directory", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := makeCertPEM(t, time.Now().Add(-time.Hour), time.Now().Add(45*24*time.Hour))
	if stored {
		paths := store.CertPaths("example.com")
		if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for path, data := range map[string][]byte{paths.Cert: certPEM, paths.Fullchain: certPEM, paths.Key: keyPEM} {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		local := cfg.Certificates[0].Deploys[0]
		for _, p := range []string{local.Fullchain, local.Key} {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(local.Fullchain, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(local.Key, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg, store, certPEM
}

func TestComputeRemoteTargetPendingWithoutMaterial(t *testing.T) {
	cfg, store, _ := remoteFixture(t, false)
	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"deploy example.com/nginx@web1:pending:certificate material not stored yet",
		"deploy example.com/local:pending:certificate material not stored yet",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
}

func TestComputeRemoteTargetCertificateWillChange(t *testing.T) {
	cfg, store, _ := remoteFixture(t, true)
	// Expired certificate: renewal is due.
	paths := store.CertPaths("example.com")
	expired, expiredKey := makeCertPEM(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	for p, data := range map[string][]byte{paths.Cert: expired, paths.Fullchain: expired, paths.Key: expiredKey} {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"hook example.com/nginx@web1:run:before deploy",
		"deploy example.com/nginx@web1:update:fullchain, key",
		"hook example.com/nginx@web1:run:after deploy",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
}

func TestComputeRemotePlansFromRecords(t *testing.T) {
	cfg, store, _ := remoteFixture(t, true)
	// Nothing recorded for the host: the kinds are installed and the hooks
	// are planned.
	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"hook example.com/nginx@web1:run:before deploy",
		"deploy example.com/nginx@web1:update:fullchain update, key update",
		"hook example.com/nginx@web1:run:after deploy",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
	if strings.Contains(got, "example.com/local") {
		t.Fatalf("current local target should have no actions:\n%s", got)
	}

	// Recorded as installed: nothing to do.
	saveRemoteRecords(t, cfg, store)
	if pl, err = Compute(cfg, store, time.Now()); err != nil || !pl.Empty() {
		t.Fatalf("got %v, actions:\n%s", err, renderActions(pl.Actions))
	}

	// A changed mode is an update of the attributes alone: no hook runs.
	remoteTarget := cfg.Certificates[0].Deploys[1]
	remoteTarget.Mode = modePtr(0o640)
	if pl, err = Compute(cfg, store, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := renderActions(pl.Actions); got != "deploy example.com/nginx@web1:update:fullchain chmod 0640, key chmod 0640\n" {
		t.Fatalf("actions:\n%s", got)
	}
	remoteTarget.Mode = nil

	// A failed attempt is retried and its error shown.
	saveRemoteRecords(t, cfg, store, storage.CertDeployFailure{Target: "nginx", Host: "web1", Error: "ssh failed"})
	if pl, err = Compute(cfg, store, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := renderActions(pl.Actions); got != "deploy example.com/nginx@web1:retry:last attempt failed: ssh failed\n" {
		t.Fatalf("actions:\n%s", got)
	}
}

// Selecting another chain rewrites the chain files, but not the key, and the
// targets are planned before the new chain is known.
func TestComputePlansChainSelection(t *testing.T) {
	cfg, store, _ := remoteFixture(t, true)
	saveRemoteRecords(t, cfg, store)
	meta, err := store.LoadCertMeta("example.com")
	if err != nil {
		t.Fatal(err)
	}
	meta.SerialNumber = "1"
	meta.CertificateURL, meta.ChainURL = "https://example.invalid/cert/1", "https://example.invalid/cert/1"
	if err := store.SaveCertMeta("example.com", *meta); err != nil {
		t.Fatal(err)
	}
	if pl, err := Compute(cfg, store, time.Now()); err != nil || !pl.Empty() {
		t.Fatalf("got %v, actions:\n%s", err, renderActions(pl.Actions))
	}

	cfg.Certificates[0].PreferredChain = "Other Root"
	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	want := `chain example.com:select:stored chain does not match preferred-chain "Other Root"
deploy example.com/local:update:fullchain update
hook example.com/nginx@web1:run:before deploy
deploy example.com/nginx@web1:update:fullchain update
hook example.com/nginx@web1:run:after deploy
`
	if got := renderActions(pl.Actions); got != want {
		t.Fatalf("actions:\n%swant:\n%s", got, want)
	}
}

func TestComputeLocalHooksOnlyWhenTheyRun(t *testing.T) {
	cfg, store, _ := remoteFixture(t, true)
	cfg.Certificates[0].Deploys = cfg.Certificates[0].Deploys[:1]
	local := cfg.Certificates[0].Deploys[0]
	local.Before, local.After = "systemctl stop service", "systemctl start service"

	// Content in place but never recorded: the after hook is still owed.
	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := renderActions(pl.Actions); got != "deploy example.com/local:record:fullchain, key not recorded as deployed\nhook example.com/local:run:after deploy\n" {
		t.Fatalf("actions:\n%s", got)
	}

	// Recorded, and only the mode differs: no hook runs.
	req, err := deploy.NewRequest("example.com", local, deploy.Material{
		Fullchain: mustRead(t, store.CertPaths("example.com").Fullchain),
		Key:       mustRead(t, store.CertPaths("example.com").Key),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertMeta("example.com", storage.CertMeta{Name: "example.com", Deploys: deploy.RequestRecords(req, "", time.Now())}); err != nil {
		t.Fatal(err)
	}
	local.Mode = modePtr(0o640)
	if pl, err = Compute(cfg, store, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := renderActions(pl.Actions); got != "deploy example.com/local:update:fullchain chmod 0640, key chmod 0640\n" {
		t.Fatalf("actions:\n%s", got)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type noopPlanDNSEditor struct{}

func (noopPlanDNSEditor) AddRecord(context.Context, challenge.EditRequest) error {
	return nil
}

func (noopPlanDNSEditor) RemoveRecord(context.Context, challenge.EditRequest) error {
	return nil
}

func (noopPlanDNSEditor) ReplaceRRSet(_ context.Context, rrset challenge.RRSet, _ challenge.ReplaceOptions) (int, error) {
	return rrset.TTL, nil
}

func TestComputePlansECHBootstrapRotatePurgeAndOrphan(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cfg := &config.Config{
		Providers: []*config.Provider{{Name: "dns", Driver: "exec"}},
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
				Name:     "alias",
				Provider: "dns",
				Mode:     "replace",
				Type:     "https",
				TTL:      300,
				Priority: 1,
				Target:   ".",
				Names:    []string{"ech.example.com"},
			}},
			Deploys: []*config.ECHDeploy{{
				Name:     "nginx",
				Current:  filepath.Join(root, "ech", "current.ech"),
				Previous: filepath.Join(root, "ech", "previous.ech"),
			}},
		}},
	}

	// Bootstrap plan before any ECH key exists.
	pl, err := Compute(cfg, store, t0)
	if err != nil {
		t.Fatalf("Compute bootstrap: %v", err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"ech edge:bootstrap:no active ECH key",
		"deploy ech/edge/nginx:pending:ECH key material not stored yet",
		"ech-dns edge:bootstrap:ECH DNS records not published",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("bootstrap actions:\n%s\nmissing %q", got, want)
		}
	}

	// Reconcile once, then verify steady-state plan is empty.
	ef := func(*config.Provider, io.Writer) (challenge.DNSEditor, error) {
		return noopPlanDNSEditor{}, nil
	}
	if _, err := ech.Reconcile(context.Background(), cfg, store, cfg.ECHs[0], ech.ReconcileOptions{
		Now:           t0,
		EditorFactory: ef,
	}); err != nil {
		t.Fatalf("Reconcile bootstrap: %v", err)
	}
	pl, err = Compute(cfg, store, t0.Add(time.Hour))
	if err != nil || !pl.Empty() {
		t.Fatalf("steady state: err=%v actions:\n%s", err, renderActions(pl.Actions))
	}

	// Rotation due after 24h.
	t1 := t0.Add(25 * time.Hour)
	pl, err = Compute(cfg, store, t1)
	if err != nil {
		t.Fatalf("Compute rotate: %v", err)
	}
	got = renderActions(pl.Actions)
	for _, want := range []string{
		"ech edge:rotate:rotation interval elapsed",
		"deploy ech/edge/nginx:update:ech-current update, ech-previous update",
		"ech-dns edge:publish:publish rotated ECHConfig",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("rotate actions:\n%s\nmissing %q", got, want)
		}
	}

	// Reconcile rotation so retiring key exists, then advance past grace period.
	if _, err := ech.Reconcile(context.Background(), cfg, store, cfg.ECHs[0], ech.ReconcileOptions{
		Now:           t1,
		EditorFactory: ef,
	}); err != nil {
		t.Fatalf("Reconcile rotate: %v", err)
	}
	pl, err = Compute(cfg, store, t1.Add(3*time.Hour))
	if err != nil {
		t.Fatalf("Compute purge: %v", err)
	}
	got = renderActions(pl.Actions)
	for _, want := range []string{
		"ech edge:purge:retiring ECH key grace period elapsed",
		"deploy ech/edge/nginx:update:ech-previous update",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("purge actions:\n%s\nmissing %q", got, want)
		}
	}
	if strings.Contains(got, "ech-dns edge") {
		t.Fatalf("purge should not touch DNS:\n%s", got)
	}

	// Orphan ECH state is reported for review.
	if err := os.MkdirAll(store.ECHDir("old-edge"), 0o755); err != nil {
		t.Fatal(err)
	}
	pl, err = Compute(cfg, store, t1.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("Compute orphan: %v", err)
	}
	if got := renderActions(pl.Actions); !strings.Contains(got, "orphan ech old-edge:review:local state exists but ech is not configured") {
		t.Fatalf("orphan actions:\n%s", got)
	}
}

func TestComputePlansECHRemoteRetryAndPendingStage(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cfg := &config.Config{
		Hosts: []*config.Host{{Name: "web1", Address: "web1.example.net"}},
		ECHs: []*config.ECH{{
			Name:          "edge",
			PublicName:    "public.example.com",
			MaxNameLength: 64,
			Key:           config.ECHKeySpec{KEM: "x25519"},
			Rotate:        config.ECHRotateSpec{Every: 24 * time.Hour, GracePeriod: 24 * time.Hour},
			Deploys: []*config.ECHDeploy{{
				Name:    "nginx",
				Hosts:   []string{"web1"},
				Current: "/etc/nginx/ech/current.ech",
			}},
		}},
	}
	kp, err := ech.Generate(ech.GenerateParams{PublicName: "public.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteECHKeyFiles("edge", "k1", kp.PrivateKey, kp.Config); err != nil {
		t.Fatal(err)
	}
	b64, err := kp.ConfigListBase64()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveECHMeta("edge", storage.ECHMeta{
		Name: "edge",
		Staged: &storage.ECHKeyRecord{
			ID: "k1", ConfigID: kp.ConfigID, KEM: kp.KEM, KEMID: kp.KEMID,
			PublicName: kp.PublicName, MaxNameLength: 64,
			CipherSuites:  []string{"hkdf-sha256/aes-256-gcm", "hkdf-sha256/aes-128-gcm", "hkdf-sha256/chacha20-poly1305"},
			CreatedAt:     t0,
			ConfigListB64: b64,
		},
		DeployFailures: []storage.CertDeployFailure{{
			Target: "nginx", Host: "web1", Since: t0, At: t0, Error: "ssh timed out",
		}},
	}); err != nil {
		t.Fatal(err)
	}

	pl, err := Compute(cfg, store, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	got := renderActions(pl.Actions)
	for _, want := range []string{
		"ech edge:resume:complete pending ECH key rollout",
		"deploy ech/edge/nginx@web1:retry:ech-current update; last attempt failed: ssh timed out",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("actions:\n%s\nmissing %q", got, want)
		}
	}
}

func TestComputePlansAccountLookupWhenURLMissing(t *testing.T) {
	root := t.TempDir()
	store := storage.New(filepath.Join(root, "state"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(root)
	if err := store.SaveAccountMeta("letsencrypt", storage.AccountMeta{
		Directory: "https://example.invalid/directory",
		Email:     "admin@example.com",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	pl, err := Compute(cfg, store, time.Now())
	if err != nil {
		t.Fatalf("Compute explicit: %v", err)
	}
	got := renderActions(pl.Actions)
	want := "account letsencrypt:lookup:account URL not recorded; will look up or register at CA"
	if !strings.Contains(got, want) {
		t.Fatalf("actions:\n%s\nmissing %q", got, want)
	}

	// Implicit account with missing URL also plans a lookup.
	if err := store.SaveAccountMeta(config.ImplicitACMEAccountName("letsencrypt"), storage.AccountMeta{
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	implicitCfg := &config.Config{
		Certificates: []*config.Certificate{{
			Name:  "example.com",
			CA:    "letsencrypt",
			Names: []string{"example.com"},
		}},
	}
	pl, err = Compute(implicitCfg, store, time.Now())
	if err != nil {
		t.Fatalf("Compute implicit: %v", err)
	}
	got = renderActions(pl.Actions)
	wantImplicit := "account letsencrypt:lookup:implicit ACME account URL not recorded; will look up or register at CA"
	if !strings.Contains(got, wantImplicit) {
		t.Fatalf("implicit actions:\n%s\nmissing %q", got, wantImplicit)
	}
}
