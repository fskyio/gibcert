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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSlugifyGitHub(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"`gibcert receive` (internal)", "gibcert-receive-internal"},
		{"Unprivileged Deploy User", "unprivileged-deploy-user"},
		{"Reload hooks", "reload-hooks"},
		{"`host`", "host"},
		{"Certificate `failover`", "certificate-failover"},
		{"Built-in CA Profiles", "built-in-ca-profiles"},
		{"[0.3.0-rc.1] - 2026-10-11", "030-rc1---2026-10-11"},
	}
	for _, tc := range cases {
		got := slugifyGitHub(tc.in)
		if got != tc.want {
			t.Errorf("slugifyGitHub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTOCLabel(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"gibcert prune [--certs] [--accounts]", "gibcert prune"},
		{"gibcert account deactivate [--yes] <account>", "gibcert account deactivate"},
		{"gibcert tlsa reconcile (--all | <certificate>...)", "gibcert tlsa reconcile"},
		{"gibcert import pem --name NAME", "gibcert import pem"},
		{"gibcert version", "gibcert version"},
		{"Built-in CA Profiles", "Built-in CA Profiles"},
	}
	for _, tc := range cases {
		if got := tocLabel(tc.in); got != tc.want {
			t.Errorf("tocLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPreprocessChangelog(t *testing.T) {
	in := `# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog.

## [Unreleased]

### Added
- Future thing.

## [0.3.0-rc.1] - 2026-10-11

### Added
- Shipped thing.

## [0.1.0] - 2026-06-06

### Added
- Initial release.

[unreleased]: https://gitfield.org/fsky/gibcert/compare/v0.3.0-rc.1...HEAD
[0.3.0-rc.1]: https://gitfield.org/fsky/gibcert/compare/v0.2.1...v0.3.0-rc.1
[0.1.0]: https://gitfield.org/fsky/gibcert/releases/tag/v0.1.0
`
	got := string(preprocessChangelog([]byte(in)))
	for _, unwanted := range []string{"All notable changes", "Keep a Changelog", "Unreleased", "Future thing", "/compare/"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("preprocessChangelog output unexpectedly contains %q:\n%s", unwanted, got)
		}
	}
	for _, wanted := range []string{
		"## [0.3.0-rc.1] - 2026-10-11",
		"## [0.1.0] - 2026-06-06",
		"[0.3.0-rc.1]: https://gitfield.org/fsky/gibcert/releases/tag/v0.3.0-rc.1",
		"[0.1.0]: https://gitfield.org/fsky/gibcert/releases/tag/v0.1.0",
		"- Shipped thing.",
		"- Initial release.",
	} {
		if !strings.Contains(got, wanted) {
			t.Errorf("preprocessChangelog output missing %q:\n%s", wanted, got)
		}
	}
}

func TestStripLeadingComments(t *testing.T) {
	in := "# Header comment\n# Second line\n\naccount letsencrypt {\n\t# inline comment\n\tca letsencrypt\n}\n"
	want := "account letsencrypt {\n\t# inline comment\n\tca letsencrypt\n}"
	if got := stripLeadingComments(in); got != want {
		t.Errorf("stripLeadingComments() =\n%q\nwant\n%q", got, want)
	}
}

func TestParseChecksums(t *testing.T) {
	in := "8c29d2e6  gibcert-0.2.1-linux-amd64.tar.gz\na2db551d *gibcert_0.2.1_linux_amd64.deb\n"
	got := parseChecksums(in)
	if got["gibcert-0.2.1-linux-amd64.tar.gz"] != "8c29d2e6" {
		t.Errorf("unexpected tar.gz sum: %q", got["gibcert-0.2.1-linux-amd64.tar.gz"])
	}
	if got["gibcert_0.2.1_linux_amd64.deb"] != "a2db551d" {
		t.Errorf("unexpected deb sum: %q", got["gibcert_0.2.1_linux_amd64.deb"])
	}
}

func TestBuildSiteEndToEnd(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			rels := []apiRelease{
				{
					TagName:     "v0.3.0-rc.1",
					Prerelease:  true,
					PublishedAt: time.Date(2026, 10, 11, 17, 45, 0, 0, time.UTC),
					HTMLURL:     "https://gitfield.org/fsky/gibcert/releases/tag/v0.3.0-rc.1",
					Assets: []apiAsset{
						{Name: "checksums.txt", Size: 120, DownloadURL: srv.URL + "/rc-sums"},
						{Name: "gibcert-0.3.0-rc.1-linux-amd64.tar.gz", Size: 4020866, DownloadURL: "https://gitfield.org/fsky/gibcert/releases/download/v0.3.0-rc.1/gibcert-0.3.0-rc.1-linux-amd64.tar.gz"},
					},
				},
				{
					TagName:     "v0.2.1",
					Prerelease:  false,
					PublishedAt: time.Date(2026, 10, 2, 18, 19, 0, 0, time.UTC),
					HTMLURL:     "https://gitfield.org/fsky/gibcert/releases/tag/v0.2.1",
					Assets: []apiAsset{
						{Name: "checksums.txt", Size: 120, DownloadURL: srv.URL + "/stable-sums"},
						{Name: "gibcert_0.2.1_linux_amd64.deb", Size: 3800000, DownloadURL: "https://gitfield.org/fsky/gibcert/releases/download/v0.2.1/gibcert_0.2.1_linux_amd64.deb"},
						{Name: "gibcert_0.2.1_linux_amd64.rpm", Size: 3810000, DownloadURL: "https://gitfield.org/fsky/gibcert/releases/download/v0.2.1/gibcert_0.2.1_linux_amd64.rpm"},
						{Name: "gibcert_0.2.1_linux_amd64.apk", Size: 3790000, DownloadURL: "https://gitfield.org/fsky/gibcert/releases/download/v0.2.1/gibcert_0.2.1_linux_amd64.apk"},
						{Name: "gibcert-0.2.1-linux-amd64.tar.gz", Size: 3905405, DownloadURL: "https://gitfield.org/fsky/gibcert/releases/download/v0.2.1/gibcert-0.2.1-linux-amd64.tar.gz"},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(rels)
		case "/stable-sums":
			_, _ = w.Write([]byte("8c29d2e61d6395484dcc8bbfbbd33ff97ee92dc8c1a16a0da5eadca185e8c1db  gibcert-0.2.1-linux-amd64.tar.gz\na2db551dbaf907d88ec20bafe99d49f5d4ee3819eb98e0596550feb965ee940a  gibcert_0.2.1_linux_amd64.deb\nb3ec662ecbf018e99fd31cbaf00e50a6e5ff4920fc09f1607661afc076ff051b  gibcert_0.2.1_linux_amd64.rpm\nc4fd773fdca129f00ae42dcba11f61b7f6aa5031ad10a2718772bad187aa162c  gibcert_0.2.1_linux_amd64.apk\n"))
		case "/rc-sums":
			_, _ = w.Write([]byte("9cae0d0f5217918cb272e1f7191e4fd6e76bdf2e307610c12dd61bcccfae1743  gibcert-0.3.0-rc.1-linux-amd64.tar.gz\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "site")
	err := buildSite(buildOptions{
		RepoDir:     "..",
		OutDir:      outDir,
		BaseURL:     "https://gibcert.fsky.io",
		ReleasesAPI: srv.URL + "/releases",
	})
	if err != nil {
		t.Fatalf("buildSite failed: %v", err)
	}

	expected := []string{
		"index.html",
		"downloads/index.html",
		"source/index.html",
		"examples/index.html",
		"changelog/index.html",
		"security/index.html",
		"style.css",
		"favicon.ico",
		"favicon.png",
		"robots.txt",
		"sitemap.xml",
		"llms.txt",
		"llms-full.txt",
		"examples.md",
		"changelog.md",
		"security.md",
		"docs/index.html",
		"docs/usage/index.html",
		"docs/usage.md",
		"docs/comparison/index.html",
		"docs/comparison.md",
		"docs/migration/index.html",
		"docs/migration.md",
		"docs/configuration/index.html",
		"docs/configuration.md",
		"docs/cli-reference/index.html",
		"docs/cli-reference.md",
		"docs/remote-deploy/index.html",
		"docs/remote-deploy.md",
		"docs/exec-dns-providers/index.html",
		"docs/exec-dns-providers.md",
		"docs/systemd/index.html",
		"docs/systemd.md",
		"docs/nix/index.html",
		"docs/nix.md",
	}
	for _, rel := range expected {
		p := filepath.Join(outDir, filepath.FromSlash(rel))
		info, err := os.Stat(p)
		if err != nil {
			t.Errorf("missing expected output %s: %v", rel, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("empty output file %s", rel)
		}
	}

	// Verify clean directory links and both sidebars on doc pages.
	cliHTML, err := os.ReadFile(filepath.Join(outDir, "docs", "cli-reference", "index.html"))
	if err != nil {
		t.Fatalf("read docs/cli-reference/index.html: %v", err)
	}
	cliStr := string(cliHTML)
	for _, wanted := range []string{
		`<link rel="alternate" type="text/markdown" href="../cli-reference.md">`,
		`href="../remote-deploy/#gibcert-receive"`,
		`class="docs-sidebar"`,
		`class="docs-toc"`,
		`>gibcert prune</a>`,
	} {
		if !strings.Contains(cliStr, wanted) {
			t.Errorf("docs/cli-reference/index.html missing %q", wanted)
		}
	}

	secHTML, err := os.ReadFile(filepath.Join(outDir, "security", "index.html"))
	if err != nil {
		t.Fatalf("read security/index.html: %v", err)
	}
	if !strings.Contains(string(secHTML), `href="../docs/remote-deploy/"`) {
		t.Errorf("expected rewritten clean docs link in security/index.html")
	}
	if strings.Contains(string(secHTML), `mailto:ethereal@telepath.im`) {
		t.Errorf("unexpected mailto autolink for XMPP address in security/index.html")
	}

	// Verify homepage canonical URL, favicon, FSKY footer link, mirrors, and no inline doc index.
	homeHTML, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	homeStr := string(homeHTML)
	for _, wanted := range []string{
		`<link rel="canonical" href="https://gibcert.fsky.io/">`,
		`<link rel="alternate" type="text/markdown" href="llms.txt">`,
		`href="favicon.ico"`,
		`href="llms.txt"`,
		`href="llms-full.txt"`,
		`href="https://fsky.io"`,
		`href="https://github.com/fskyio/gibcert"`,
		`href="https://open-git.com/fsky/gibcert"`,
		`v0.2.1`,
		`v0.3.0-rc.1`,
	} {
		if !strings.Contains(homeStr, wanted) {
			t.Errorf("index.html missing expected %q", wanted)
		}
	}
	if _, footer, ok := strings.Cut(homeStr, `<footer class="site-footer">`); ok && strings.Contains(footer, "llms.txt") {
		t.Errorf("site footer should not include llms.txt")
	}
	if strings.Contains(homeStr, `id="documentation"`) {
		t.Errorf("index.html should no longer render the inline documentation listing")
	}
	if strings.Contains(homeStr, `class="footer-links"`) {
		t.Errorf("index.html should not render footer-links")
	}
	if strings.Contains(homeStr, `<li><a href="examples/">Examples</a></li>`) ||
		strings.Contains(homeStr, `<li><a href="changelog/">Changelog</a></li>`) {
		t.Errorf("navbar should not include Examples or Changelog links")
	}

	// Verify dedicated Source page.
	srcHTML, err := os.ReadFile(filepath.Join(outDir, "source", "index.html"))
	if err != nil {
		t.Fatalf("read source/index.html: %v", err)
	}
	srcStr := string(srcHTML)
	for _, wanted := range []string{
		`<link rel="canonical" href="https://gibcert.fsky.io/source/">`,
		`href="https://gitfield.org/fsky/gibcert/issues"`,
		`href="https://gitfield.org/fsky/gibcert/pulls"`,
		`href="https://github.com/fskyio/gibcert"`,
		`href="https://open-git.com/fsky/gibcert"`,
		`href="../security/"`,
		`id="build"`,
	} {
		if !strings.Contains(srcStr, wanted) {
			t.Errorf("source/index.html missing expected %q", wanted)
		}
	}

	// Verify examples page uses sidebar layout.
	exHTML, err := os.ReadFile(filepath.Join(outDir, "examples", "index.html"))
	if err != nil {
		t.Fatalf("read examples/index.html: %v", err)
	}
	if !strings.Contains(string(exHTML), `class="docs-layout toc-only"`) {
		t.Errorf("examples/index.html missing sidebar layout")
	}
	if !strings.Contains(string(exHTML), `<link rel="alternate" type="text/markdown" href="../examples.md">`) {
		t.Errorf("examples/index.html missing alternate markdown link")
	}

	// Verify downloads page renders both release channels, direct links, SHA-256, and changelogs.
	dlHTML, err := os.ReadFile(filepath.Join(outDir, "downloads", "index.html"))
	if err != nil {
		t.Fatalf("read downloads/index.html: %v", err)
	}
	dlStr := string(dlHTML)
	for _, wanted := range []string{
		`id="channel-stable"`,
		`id="channel-pre"`,
		`gibcert_0.2.1_linux_amd64.deb`,
		`gibcert_0.2.1_linux_amd64.rpm`,
		`gibcert_0.2.1_linux_amd64.apk`,
		`<span class="dl-fmt">.rpm</span>`,
		`<span class="dl-fmt">.apk</span>`,
		`gibcert-0.2.1-linux-amd64.tar.gz`,
		`8c29d2e61d6395484dcc8bbfbbd33ff97ee92dc8c1a16a0da5eadca185e8c1db`,
		`gibcert-0.3.0-rc.1-linux-amd64.tar.gz`,
		`9cae0d0f5217918cb272e1f7191e4fd6e76bdf2e307610c12dd61bcccfae1743`,
		`Changelog for v0.2.1`,
		`Changelog for v0.3.0-rc.1`,
		`../changelog/#021---2026-10-02`,
		`../changelog/#030-rc1---2026-10-11`,
	} {
		if !strings.Contains(dlStr, wanted) {
			t.Errorf("downloads/index.html missing expected %q", wanted)
		}
	}

	// Verify changelog page strips intro/unreleased, links releases to gitfield, and uses sidebar.
	clHTML, err := os.ReadFile(filepath.Join(outDir, "changelog", "index.html"))
	if err != nil {
		t.Fatalf("read changelog/index.html: %v", err)
	}
	clStr := string(clHTML)
	for _, unwanted := range []string{"All notable changes", "Keep a Changelog", "Unreleased"} {
		if strings.Contains(clStr, unwanted) {
			t.Errorf("changelog/index.html unexpectedly contains %q", unwanted)
		}
	}
	for _, wanted := range []string{
		`class="docs-layout toc-only"`,
		`class="docs-toc"`,
		`href="#030---2026-12-07"`,
		`href="https://gitfield.org/fsky/gibcert/releases/tag/v0.3.0"`,
		`href="#030-rc2---2026-12-06"`,
		`href="https://gitfield.org/fsky/gibcert/releases/tag/v0.3.0-rc.2"`,
		`href="#030-rc1---2026-10-11"`,
		`href="https://gitfield.org/fsky/gibcert/releases/tag/v0.3.0-rc.1"`,
		`href="https://gitfield.org/fsky/gibcert/releases/tag/v0.2.1"`,
		`href="https://gitfield.org/fsky/gibcert/releases/tag/v0.2.0"`,
		`href="https://gitfield.org/fsky/gibcert/releases/tag/v0.1.0"`,
	} {
		if !strings.Contains(clStr, wanted) {
			t.Errorf("changelog/index.html missing expected %q", wanted)
		}
	}

	// Verify llms.txt structure, sections, and Markdown URLs.
	llmsRaw, err := os.ReadFile(filepath.Join(outDir, "llms.txt"))
	if err != nil {
		t.Fatalf("read llms.txt: %v", err)
	}
	llmsStr := string(llmsRaw)
	if !strings.HasPrefix(llmsStr, "# gibcert\n\n> ") {
		t.Errorf("llms.txt should start with H1 and blockquote, got:\n%s", llmsStr[:min(len(llmsStr), 120)])
	}
	for _, wanted := range []string{
		"## Getting Started",
		"## Reference",
		"## Operations",
		"## Examples",
		"## Optional",
		"[Usage Guide](https://gibcert.fsky.io/docs/usage.md):",
		"[Configuration Reference](https://gibcert.fsky.io/docs/configuration.md):",
		"[CLI Reference](https://gibcert.fsky.io/docs/cli-reference.md):",
		"[Configuration Examples](https://gibcert.fsky.io/examples.md):",
		"[Security](https://gibcert.fsky.io/security.md):",
		"[Changelog](https://gibcert.fsky.io/changelog.md):",
		"[Full Documentation Bundle](https://gibcert.fsky.io/llms-full.txt):",
	} {
		if !strings.Contains(llmsStr, wanted) {
			t.Errorf("llms.txt missing expected %q", wanted)
		}
	}

	// Verify llms-full.txt bundles core docs, examples, and security, without changelog noise.
	llmsFullRaw, err := os.ReadFile(filepath.Join(outDir, "llms-full.txt"))
	if err != nil {
		t.Fatalf("read llms-full.txt: %v", err)
	}
	llmsFullStr := string(llmsFullRaw)
	for _, wanted := range []string{
		"Source: https://gibcert.fsky.io/docs/usage.md",
		"Source: https://gibcert.fsky.io/docs/configuration.md",
		"Source: https://gibcert.fsky.io/examples.md",
		"Source: https://gibcert.fsky.io/security.md",
	} {
		if !strings.Contains(llmsFullStr, wanted) {
			t.Errorf("llms-full.txt missing expected %q", wanted)
		}
	}
	if strings.Contains(llmsFullStr, "Source: https://gibcert.fsky.io/changelog.md") {
		t.Errorf("llms-full.txt should not include changelog.md")
	}

	// Verify changelog.md applies the same preprocessing as changelog/index.html.
	clMD, err := os.ReadFile(filepath.Join(outDir, "changelog.md"))
	if err != nil {
		t.Fatalf("read changelog.md: %v", err)
	}
	if strings.Contains(string(clMD), "Unreleased") {
		t.Errorf("changelog.md unexpectedly contains Unreleased section")
	}

	// Verify examples.md contains curated examples and links to Markdown docs.
	exMD, err := os.ReadFile(filepath.Join(outDir, "examples.md"))
	if err != nil {
		t.Fatalf("read examples.md: %v", err)
	}
	for _, wanted := range []string{
		"# Configuration Examples",
		"## HTTP-01 (Webroot)",
		"(docs/usage.md#first-configuration)",
		"```scfg",
		"## More Examples",
	} {
		if !strings.Contains(string(exMD), wanted) {
			t.Errorf("examples.md missing expected %q", wanted)
		}
	}
}

func TestBuildSiteWithoutBaseURL(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "site")
	err := buildSite(buildOptions{
		RepoDir:     "..",
		OutDir:      outDir,
		BaseURL:     "",
		ReleasesAPI: "",
	})
	if err != nil {
		t.Fatalf("buildSite without baseURL failed: %v", err)
	}
	llmsRaw, err := os.ReadFile(filepath.Join(outDir, "llms.txt"))
	if err != nil {
		t.Fatalf("read llms.txt: %v", err)
	}
	if !strings.Contains(string(llmsRaw), "[Usage Guide](docs/usage.md):") {
		t.Errorf("expected relative links in llms.txt when baseURL is empty, got:\n%s", string(llmsRaw))
	}
}
