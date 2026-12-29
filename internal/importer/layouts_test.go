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

package importer

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

const (
	leDirectory   = "https://acme-v02.api.letsencrypt.org/directory"
	leV1Directory = "https://acme-v01.api.letsencrypt.org/directory"
)

// writeTree writes files (relative path to content) below root.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func accountKeyPEM(t *testing.T) string {
	t.Helper()
	_, keyPEM := makeECKeyPEM(t, elliptic.P256())
	return string(keyPEM)
}

func certbotKeyJSON(t *testing.T) string {
	t.Helper()
	k, _ := makeECKeyPEM(t, elliptic.P256())
	return string(marshalECJWK(t, k))
}

// dehydratedCAHash mirrors dehydrated's `echo "${CA}" | urlbase64`.
func dehydratedCAHash(ca string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(ca + "\n"))
}

func parseConfig(t *testing.T, s string) *config.Config {
	t.Helper()
	cfg, err := config.Read(strings.NewReader(s))
	if err != nil {
		t.Fatalf("config.Read: %v\n%s", err, s)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v\n%s", err, s)
	}
	return cfg
}

func importClient(t *testing.T, store *storage.Store, opts ClientOptions) *ImportReport {
	t.Helper()
	rep, err := ImportClient(context.Background(), store, opts)
	if err != nil {
		t.Fatalf("ImportClient: %v", err)
	}
	return rep
}

func validCert(t *testing.T, names ...string) fakeCert {
	t.Helper()
	return makeCert(t, true, names, time.Now().Add(60*24*time.Hour))
}

func TestImportSkipsDeactivatedSourceAccounts(t *testing.T) {
	dehydratedDir := "accounts/" + dehydratedCAHash(leDirectory)
	acmeshDir := "ca/acme-v02.api.letsencrypt.org/directory/deactivated/123"
	tests := map[string]map[string]string{
		"dehydrated": {
			dehydratedDir + "/account_key.pem":        accountKeyPEM(t),
			dehydratedDir + "/registration_info.json": `{"status":"valid"}`,
			dehydratedDir + "/deactivated":            "",
		},
		"acme.sh": {
			acmeshDir + "/account.key":  accountKeyPEM(t),
			acmeshDir + "/account.json": `{"status":"valid"}`,
			acmeshDir + "/ca.conf":      "ACCOUNT_URL='https://acme-v02.api.letsencrypt.org/acme/acct/123'\n",
		},
	}
	for client, files := range tests {
		t.Run(client, func(t *testing.T) {
			src, store := t.TempDir(), storage.New(t.TempDir())
			writeTree(t, src, files)
			rep := importClient(t, store, ClientOptions{Path: src})
			if len(rep.Results) != 1 || rep.Results[0].Status != StatusSkipped || rep.Results[0].Name != "letsencrypt" ||
				!strings.Contains(rep.Results[0].Detail, "deactivated") {
				t.Fatalf("results=%+v, want skipped deactivated letsencrypt account", rep.Results)
			}
			if fileExists(store.AccountKeyPath("letsencrypt")) {
				t.Fatal("deactivated account key was stored")
			}
		})
	}
}

func TestImportACMEShAccountOnCustomPort(t *testing.T) {
	// acme.sh drops the port: ca/<host>/<path>/.
	const directory = "https://ca.corp.example:9000/acme/acme/directory"
	files := map[string]string{
		"account.conf": "ACCOUNT_EMAIL='global@example.com'\n",
		"ca/ca.corp.example/acme/acme/directory/account.key":  accountKeyPEM(t),
		"ca/ca.corp.example/acme/acme/directory/account.json": `{"status":"valid"}`,
		"ca/ca.corp.example/acme/acme/directory/ca.conf":      "ACCOUNT_URL='https://ca.corp.example:9000/acme/acme/account/x'\nCA_EMAIL='pki@corp.example,ops@corp.example'\n",
	}
	for _, withCert := range []bool{true, false} {
		src, store := t.TempDir(), storage.New(t.TempDir())
		writeTree(t, src, files)
		if withCert {
			writeACMEShDir(t, src, "a.corp.example", "a.corp.example", validCert(t, "a.corp.example"), "Le_API='"+directory+"'\n")
		}
		importClient(t, store, ClientOptions{Path: src})
		meta, err := store.LoadAccountMeta("ca.corp.example-9000")
		if err != nil || meta.Directory != directory || meta.Email != "pki@corp.example" {
			t.Fatalf("withCert=%v account meta=%+v err=%v", withCert, meta, err)
		}
		if !withCert {
			continue
		}
		cert, err := store.LoadCertMeta("a.corp.example")
		if err != nil || cert.Account != "ca.corp.example-9000" {
			t.Fatalf("cert meta=%+v err=%v, want linked account", cert, err)
		}
	}
}

func TestImportAccountsFromRetiredLetsEncryptEndpoint(t *testing.T) {
	// Both clients keep the account in the v1 directory and symlink v2 to it.
	t.Run("certbot", func(t *testing.T) {
		src, store := t.TempDir(), storage.New(t.TempDir())
		writeTree(t, src, map[string]string{
			"accounts/acme-v01.api.letsencrypt.org/directory/abc/private_key.json": certbotKeyJSON(t),
			"accounts/acme-v01.api.letsencrypt.org/directory/abc/regr.json":        `{"uri":"https://acme-v01.api.letsencrypt.org/acme/reg/7","body":{}}`,
			"accounts/acme-v02.api.letsencrypt.org/.keep":                          "",
		})
		if err := os.Symlink(filepath.Join(src, "accounts/acme-v01.api.letsencrypt.org/directory"),
			filepath.Join(src, "accounts/acme-v02.api.letsencrypt.org/directory")); err != nil {
			t.Fatal(err)
		}
		// --verify must not trip over the recorded v1 URL.
		rep := importClient(t, store, ClientOptions{Path: src, Verify: func(_ context.Context, _, directory string, _ crypto.Signer) (*VerifiedAccount, error) {
			if directory != leDirectory {
				t.Errorf("verify used directory %q", directory)
			}
			return &VerifiedAccount{URL: "https://acme-v02.api.letsencrypt.org/acme/acct/7", Status: "valid"}, nil
		}})
		meta, err := store.LoadAccountMeta("letsencrypt")
		if err != nil || meta.Directory != leDirectory || meta.URL != "https://acme-v02.api.letsencrypt.org/acme/acct/7" {
			t.Fatalf("meta=%+v err=%v results=%+v", meta, err, rep.Results)
		}
	})
	t.Run("dehydrated", func(t *testing.T) {
		src, store := t.TempDir(), storage.New(t.TempDir())
		writeTree(t, src, map[string]string{
			"accounts/" + dehydratedCAHash(leV1Directory) + "/account_key.pem": accountKeyPEM(t),
		})
		if err := os.Symlink(dehydratedCAHash(leV1Directory), filepath.Join(src, "accounts", dehydratedCAHash(leDirectory))); err != nil {
			t.Fatal(err)
		}
		rep := importClient(t, store, ClientOptions{Path: src})
		meta, err := store.LoadAccountMeta("letsencrypt")
		if err != nil || meta.Directory != leDirectory {
			t.Fatalf("meta=%+v err=%v results=%+v", meta, err, rep.Results)
		}
	})
}

func TestImportCaddyCustomCADirectoryFromCertMetadata(t *testing.T) {
	const (
		custom   = "https://ca.corp.example:9000/acme/acme/directory"
		slug     = "ca.corp.example-9000-acme-acme-directory"
		fallback = "https://fallback.example:9000/directory"
	)
	for _, tc := range []struct {
		name, slug, recorded, fallback, want string
	}{
		{"recorded URL matches slug", slug, custom, "", custom},
		{"recorded URL wins over --directory", slug, custom, fallback, custom},
		{"recorded URL from another CA is ignored", "other.example-9000-directory", custom, "", ""},
		{"IPv6 host", "fd00--5-9000-acme-acme-directory", "https://[fd00::5]:9000/acme/acme/directory", "", "https://[fd00::5]:9000/acme/acme/directory"},
		// Caddy 2.6 does not record the URL.
		{"no recorded URL", slug, "", "", ""},
		{"no recorded URL uses --directory", slug, "", fallback, fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, store := t.TempDir(), storage.New(t.TempDir())
			fc := validCert(t, "app.corp.example")
			certDir := "certificates/" + tc.slug + "/app.corp.example/app.corp.example"
			writeTree(t, src, map[string]string{
				"acme/" + tc.slug + "/users/ops@example.com/ops.key":  accountKeyPEM(t),
				"acme/" + tc.slug + "/users/ops@example.com/ops.json": `{"status":"valid"}`,
				certDir + ".crt":  string(fc.leafPEM),
				certDir + ".key":  string(fc.keyPEM),
				certDir + ".json": `{"issuer_data":{"ca":"` + tc.recorded + `"}}`,
			})
			importClient(t, store, ClientOptions{Path: src, Directory: tc.fallback})
			meta, err := store.LoadCertMeta("app.corp.example")
			if err != nil || meta.Directory != tc.want {
				t.Fatalf("meta=%+v err=%v, want directory %q", meta, err, tc.want)
			}
		})
	}
}

func TestImportCaddyInternalCertIsNotLinked(t *testing.T) {
	src, store := t.TempDir(), storage.New(t.TempDir())
	fc := validCert(t, "nas.lan")
	writeTree(t, src, map[string]string{
		"acme/acme-v02.api.letsencrypt.org-directory/users/ops@example.com/ops.key":  accountKeyPEM(t),
		"acme/acme-v02.api.letsencrypt.org-directory/users/ops@example.com/ops.json": `{"status":"valid"}`,
		"certificates/local/nas.lan/nas.lan.crt":                                     string(fc.leafPEM),
		"certificates/local/nas.lan/nas.lan.key":                                     string(fc.keyPEM),
	})
	importClient(t, store, ClientOptions{Path: src, Directory: leDirectory})
	meta, err := store.LoadCertMeta("nas.lan")
	if err != nil || meta.Account != "" || meta.Directory != "" {
		t.Fatalf("meta=%+v err=%v, want no account or directory", meta, err)
	}
}

func TestImportLinksCertsOnlyToAccountsWithTheSameKey(t *testing.T) {
	src := t.TempDir()
	writeTree(t, src, map[string]string{
		"accounts/acme-v02.api.letsencrypt.org/directory/abc/private_key.json": certbotKeyJSON(t),
	})
	writeCertbotDir(t, src, "example.com", validCert(t, "example.com"), "[renewalparams]\naccount = abc\nserver = "+leDirectory+"\n")

	// Another account already uses the target name.
	store := storage.New(t.TempDir())
	if _, err := ImportAccountMaterials(context.Background(), store, []AccountMaterial{{
		Name: "letsencrypt", KeyRaw: []byte(accountKeyPEM(t)), Directory: leDirectory,
	}}, AccountOptions{}); err != nil {
		t.Fatal(err)
	}
	rep := importClient(t, store, ClientOptions{Path: src})
	if rep.Results[0].Status != StatusSkipped || !strings.Contains(rep.Results[0].Detail, "different account key") {
		t.Fatalf("account result=%+v", rep.Results[0])
	}
	if meta, err := store.LoadCertMeta("example.com"); err != nil || meta.Account != "" {
		t.Fatalf("meta=%+v err=%v, want no account", meta, err)
	}

	// The same key stored by an earlier run is linked, even with --certs.
	store = storage.New(t.TempDir())
	importClient(t, store, ClientOptions{Path: src, Accounts: true})
	importClient(t, store, ClientOptions{Path: src, Certs: true})
	if meta, err := store.LoadCertMeta("example.com"); err != nil || meta.Account != "letsencrypt" {
		t.Fatalf("meta=%+v err=%v, want letsencrypt", meta, err)
	}
}

func TestResolveAccountNamesAgainstConfig(t *testing.T) {
	const implicit = "challenge http-01 {\n  webroot /tmp\n}\ncertificate other.example {\n  ca letsencrypt\n  names other.example\n}\n"
	tests := []struct {
		name   string
		config string
		emails []string
		want   []string
	}{
		{"exact email keeps the name", "account prod {\n  ca letsencrypt\n  email ops@example.com\n}\n",
			[]string{"dev@example.com", "ops@example.com"}, []string{"letsencrypt", "prod"}},
		{"derived name avoids the configured one", "account letsencrypt {\n  email ops@example.com\n}\n",
			[]string{"dev@example.com", "ops@example.com"}, []string{"letsencrypt-dev", "letsencrypt"}},
		{"no email match is ambiguous", "account prod {\n  ca letsencrypt\n}\n",
			[]string{"dev@example.com", "ops@example.com"}, []string{"letsencrypt-dev", "letsencrypt-ops"}},
		{"implicit account names get no suffix", implicit,
			[]string{"dev@example.com", "ops@example.com"}, []string{"letsencrypt-dev", "letsencrypt-ops"}},
		{"single account takes the implicit name", implicit,
			[]string{"dev@example.com"}, []string{"ca:letsencrypt"}},
		{"unmatched account avoids configured names", "account letsencrypt {\n  email a@example.com\n}\naccount second {\n  ca letsencrypt\n  email b@example.com\n}\n",
			[]string{"dev@example.com"}, []string{"letsencrypt-dev"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var accounts []AccountCandidate
			for _, email := range tc.emails {
				accounts = append(accounts, AccountCandidate{SourceID: email, Material: AccountMaterial{Directory: leDirectory, Email: email}})
			}
			cfg := parseConfig(t, tc.config)
			resolveAccountNames(accounts, cfg)
			refs := map[string]bool{}
			for _, r := range configuredAccountRefs(cfg) {
				refs[r.name] = true
			}
			for i, a := range accounts {
				if a.Material.Name != tc.want[i] {
					t.Errorf("%s got name %q, want %q", a.SourceID, a.Material.Name, tc.want[i])
				}
				if matched := a.Material.NameReason == "matched config"; matched != refs[a.Material.Name] {
					t.Errorf("%s got name %q with reason %q", a.SourceID, a.Material.Name, a.Material.NameReason)
				}
			}
		})
	}
}

func TestConfigSnippetIsValidWithExistingConfig(t *testing.T) {
	const challenge = "challenge http-01 {\n  webroot /tmp\n}\n"
	src := t.TempDir()
	writeTree(t, src, map[string]string{
		"accounts/acme-v02.api.letsencrypt.org/directory/abc/private_key.json": certbotKeyJSON(t),
		"accounts/acme-v02.api.letsencrypt.org/directory/def/private_key.json": certbotKeyJSON(t),
	})
	writeCertbotDir(t, src, "example.com", validCert(t, "example.com"), "[renewalparams]\naccount = abc\nserver = "+leDirectory+"\n")
	stored := storage.New(t.TempDir())
	importClient(t, stored, ClientOptions{Path: src, Accounts: true})

	tests := []struct {
		name   string
		store  *storage.Store
		config string
		opts   ClientOptions
		want   string // account or CA the certificate block refers to
	}{
		{"both", storage.New(t.TempDir()), challenge, ClientOptions{}, "account letsencrypt-abc"},
		{"certs without the account", storage.New(t.TempDir()), challenge, ClientOptions{Certs: true}, "ca letsencrypt"},
		{"certs with a stored account", stored, challenge, ClientOptions{Certs: true}, "account letsencrypt-abc"},
		{"account already configured", storage.New(t.TempDir()), challenge + "account prod {\n  ca letsencrypt\n}\n",
			ClientOptions{Map: map[string]string{"abc": "prod"}}, "account prod"},
		{"implicit account configured", storage.New(t.TempDir()), challenge + "certificate other.example {\n  ca letsencrypt\n  names other.example\n}\n",
			ClientOptions{}, "account letsencrypt-abc"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.Path = src
			tc.opts.Config = parseConfig(t, tc.config)
			tc.opts.DryRun = true
			rep := importClient(t, tc.store, tc.opts)
			parseConfig(t, tc.config+rep.ConfigSnippet)
			if want := "certificate example.com {\n  " + tc.want + "\n"; !strings.Contains(rep.ConfigSnippet, want) {
				t.Fatalf("snippet lacks %q:\n%s", want, rep.ConfigSnippet)
			}
		})
	}

	// A second run after appending the snippet has nothing left to add.
	full := challenge + "account letsencrypt-abc {\n  ca letsencrypt\n}\ncertificate example.com {\n  account letsencrypt-abc\n  names example.com\n}\n"
	rep := importClient(t, storage.New(t.TempDir()), ClientOptions{Path: src, Config: parseConfig(t, full), DryRun: true,
		Map: map[string]string{"account/abc": "letsencrypt-abc"}, Only: []string{"cert/example.com", "account/abc"}})
	parseConfig(t, full+rep.ConfigSnippet)
}

func TestPEMSnippetDefinesReferencedAccount(t *testing.T) {
	dir := t.TempDir()
	fc := validCert(t, "example.com")
	writeTree(t, dir, map[string]string{"cert.pem": string(fc.leafPEM), "key.pem": string(fc.keyPEM)})
	opts := PEMOptions{
		Name: "example.com", FullchainPath: filepath.Join(dir, "cert.pem"), KeyPath: filepath.Join(dir, "key.pem"),
		Account: "prod", Directory: leDirectory, DryRun: true,
	}
	rep, err := ImportPEMWithReport(storage.New(t.TempDir()), opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	parseConfig(t, "challenge http-01 {\n  webroot /tmp\n}\n"+rep.ConfigSnippet)

	opts.Account = "../outside"
	if _, err := ImportPEMWithReport(storage.New(t.TempDir()), opts, nil); err == nil {
		t.Fatal("expected error for unsafe --account")
	}
}

func TestCanonicalDirectoryURL(t *testing.T) {
	cfg := parseConfig(t, "ca corp {\n  directory https://ca.example/acme/dir/\n}\n")
	for raw, want := range map[string]string{
		"":                                 "",
		"https://unknown.example/dir/":     "https://unknown.example/dir/",
		"https://CA.example/acme/dir":      "https://ca.example/acme/dir/",
		leDirectory + "/":                  leDirectory,
		leV1Directory:                      leDirectory,
		"https://acme.zerossl.com/v2/dv90": "https://acme.zerossl.com/v2/DV90",
	} {
		if got := CanonicalDirectoryURL(raw, cfg); got != want {
			t.Errorf("CanonicalDirectoryURL(%q) = %q, want %q", raw, got, want)
		}
	}
}

// The expected slugs were produced by CertMagic v0.25.6.
func TestCertMagicSlugMatchesCertMagic(t *testing.T) {
	for directory, want := range map[string]string{
		"https://acme-v02.api.letsencrypt.org/directory":   "acme-v02.api.letsencrypt.org-directory",
		"https://acme.zerossl.com/v2/DV90":                 "acme.zerossl.com-v2-dv90",
		"https://acme.digicert.com/v2/acme/directory/":     "acme.digicert.com-v2-acme-directory",
		"https://ca.corp.example:9000/acme/acme/directory": "ca.corp.example-9000-acme-acme-directory",
		"https://[fd00::5]:9000/acme/acme/directory":       "fd00--5-9000-acme-acme-directory",
		"https://ca.corp.example/acme/my+prov/directory":   "ca.corp.example-acme-my_plus_prov-directory",
		"https://ca.corp.example/acme/my%20prov/directory": "ca.corp.example-acme-my_prov-directory",
		"https://ca.corp.example/acme/ops@corp/directory":  "ca.corp.example-acme-ops@corp-directory",
		"https://ca.corp.example/acme/~x/directory":        "ca.corp.example-acme-x-directory",
		"https://ca.corp.example//acme//directory":         "ca.corp.example-acme--directory",
		"not a url": "",
	} {
		if got := CertMagicSlug(directory); got != want {
			t.Errorf("CertMagicSlug(%q) = %q, want %q", directory, got, want)
		}
	}
}

func TestDirectoryForCertMagicSlugRejectsAmbiguousSlugs(t *testing.T) {
	for slug, want := range map[string]string{
		"acme.example.org-directory":               "https://acme.example.org/directory",
		"ca.corp.example-9000-directory":           "",
		"ca.corp.example-9000-acme-acme-directory": "",
		"local": "",
	} {
		if got := DirectoryForCertMagicSlug(slug, nil); got != want {
			t.Errorf("DirectoryForCertMagicSlug(%q) = %q, want %q", slug, got, want)
		}
	}
}
