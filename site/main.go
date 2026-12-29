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
	"bytes"
	"embed"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	repoURL        = "https://gitfield.org/fsky/gibcert"
	repoBranchBase = repoURL + "/src/branch/main/"
	releasesURL    = repoURL + "/releases"
	gibdnsURL      = "https://gitfield.org/gibdns/gibdns"
	githubURL      = "https://github.com/fskyio/gibcert"
	openGitURL     = "https://open-git.com/fsky/gibcert"
	fskyURL        = "https://fsky.io"
)

//go:embed templates/*.html static/*
var embeddedFS embed.FS

type navItem struct {
	Label    string
	Href     string
	Active   bool
	External bool
}

type pageBase struct {
	Title        string
	Description  string
	Canonical    string
	MarkdownHref string
	BodyClass    string
	Root         string
	Nav          []navItem
	RepoURL      string
	ReleasesURL  string
	GibdnsURL    string
	GitHubURL    string
	OpenGitURL   string
	FSKYURL      string
}

type docSpec struct {
	Src         string
	Out         string
	Group       string
	Title       string
	Summary     string
	TOCMaxLevel int
	NavSection  string
	InDocsIndex bool
}

type docLink struct {
	Title   string
	Href    string
	Summary string
	Active  bool
}

type docGroup struct {
	Name  string
	Items []docLink
}

type homeData struct {
	pageBase
	Releases releaseSummary
}

type downloadsData struct {
	pageBase
	Releases releaseSummary
}

type sourceData struct {
	pageBase
}

type docsIndexData struct {
	pageBase
	Sidebar       []docGroup
	Groups        []docGroup
	Man1URL       string
	ManReceiveURL string
	Man5URL       string
	ExampleURL    string
}

type docPageData struct {
	pageBase
	Heading          string
	Breadcrumb       bool
	DocsIndexHref    string
	ShowPagesSidebar bool
	ShowTOCSidebar   bool
	TOCLabel         string
	Sidebar          []docGroup
	TOC              []tocEntry
	TOCOpen          bool
	Body             template.HTML
	Prev             *docLink
	Next             *docLink
	SourcePath       string
	SourceURL        string
}

type exampleSpec struct {
	ID          string
	Title       string
	File        string
	Summary     string
	Details     string
	DocOut      string
	DocFragment string
	DocLabel    string
}

type renderedExample struct {
	exampleSpec
	DocHref   string
	Code      string
	SourceURL string
}

type extraExample struct {
	File      string
	Summary   string
	SourceURL string
}

type examplesData struct {
	pageBase
	Examples []renderedExample
	More     []extraExample
	RepoDir  string
}

var docGroupOrder = []string{"Getting Started", "Migration", "Reference", "Operations"}

var markdownPages = []docSpec{
	{
		Src:         "docs/usage.md",
		Out:         "docs/usage/index.html",
		Group:       "Getting Started",
		Title:       "Usage Guide",
		Summary:     "Platform paths, first configuration, Tor .onion and ECH workflows, check/plan/apply, timers, pruning, and importing existing certs.",
		TOCMaxLevel: 3,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/comparison.md",
		Out:         "docs/comparison/index.html",
		Group:       "Getting Started",
		Title:       "Comparison and Fit",
		Summary:     "Where gibcert fits alongside web-server ACME, traditional ACME clients, OS tools, and private PKIs.",
		TOCMaxLevel: 2,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/migration.md",
		Out:         "docs/migration/index.html",
		Group:       "Migration",
		Title:       "Migration Guide",
		Summary:     "Switching to gibcert from Certbot, acme.sh, Caddy, lego, dehydrated, uacme, or any other ACME client: import accounts and certificates, wire up the config, cut over renewal, and roll back.",
		TOCMaxLevel: 3,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/configuration.md",
		Out:         "docs/configuration/index.html",
		Group:       "Reference",
		Title:       "Configuration Reference",
		Summary:     "Complete reference for gibcert.scfg blocks, built-in CA profiles, challenges (including onion-csr-01), groups, hosts, deploy targets, TLSA, and ECH.",
		TOCMaxLevel: 3,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/cli-reference.md",
		Out:         "docs/cli-reference/index.html",
		Group:       "Reference",
		Title:       "CLI Reference",
		Summary:     "Global flags, subcommands, exit statuses, and command options.",
		TOCMaxLevel: 3,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/remote-deploy.md",
		Out:         "docs/remote-deploy/index.html",
		Group:       "Operations",
		Title:       "Remote Deploy",
		Summary:     "Cross-machine deployment over OpenSSH using standalone gibcert-receive, receiver policy flags, strict host key checks, and unprivileged deploy users.",
		TOCMaxLevel: 2,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/exec-dns-providers.md",
		Out:         "docs/exec-dns-providers/index.html",
		Group:       "Operations",
		Title:       "External DNS Providers",
		Summary:     "Using gibdns exec providers (Cloudflare, deSEC, Gcore, or custom binaries) for DNS-01, DANE/TLSA, and ECH HTTPS/SVCB.",
		TOCMaxLevel: 2,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/systemd.md",
		Out:         "docs/systemd/index.html",
		Group:       "Operations",
		Title:       "Systemd Setup",
		Summary:     "Installing and hardening gibcert.service and gibcert.timer, including privilege-separated two-phase issuer/deployer units.",
		TOCMaxLevel: 2,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "docs/nix.md",
		Out:         "docs/nix/index.html",
		Group:       "Operations",
		Title:       "Nix Integration",
		Summary:     "Nix packages, pure SCFG config library, NixOS controller and gibcert-receive modules, Home Manager, and nix-darwin support.",
		TOCMaxLevel: 2,
		NavSection:  "docs",
		InDocsIndex: true,
	},
	{
		Src:         "CHANGELOG.md",
		Out:         "changelog/index.html",
		Title:       "Changelog",
		Summary:     "Release history and notable changes in gibcert.",
		TOCMaxLevel: 2,
		NavSection:  "changelog",
		InDocsIndex: false,
	},
	{
		Src:         "SECURITY.md",
		Out:         "security/index.html",
		Title:       "Security",
		Summary:     "Vulnerability reporting and gibcert's key, credential, and file deployment security model.",
		TOCMaxLevel: 2,
		NavSection:  "security",
		InDocsIndex: false,
	},
}

var curatedExamples = []exampleSpec{
	{
		ID:          "http-01",
		Title:       "HTTP-01 (Webroot)",
		File:        "http-01.scfg",
		Summary:     "The simplest ACME setup when an existing web server can serve files under /.well-known/acme-challenge/.",
		Details:     "Defines a Let's Encrypt account, a shared webroot challenge, and a deploy target that writes fullchain.pem and privkey.pem with mode 0640 before reloading nginx.",
		DocOut:      "docs/usage/index.html",
		DocFragment: "first-configuration",
		DocLabel:    "Usage Guide: First Configuration",
	},
	{
		ID:       "dns-cloudflare",
		Title:    "DNS-01 with Cloudflare (gibdns)",
		File:     "dns-cloudflare.scfg",
		Summary:  "Issue wildcard certificates or certificates for internal hosts using an external gibdns provider binary.",
		Details:  "API tokens are read from a mode-0600 file at runtime and passed to gibdns-cloudflare over the exec protocol without writing credentials into gibcert state.",
		DocOut:   "docs/exec-dns-providers/index.html",
		DocLabel: "External DNS Providers",
	},
	{
		ID:          "dns-alias",
		Title:       "DNS-01 Alias Mode",
		File:        "dns-alias.scfg",
		Summary:     "Keep DNS write credentials scoped to a separate delegated zone instead of your production DNS zone.",
		Details:     "Point a static CNAME from _acme-challenge.<domain> into the alias zone, then pick either alias-domain (per-name targets) or alias-fqdn (a single shared target).",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "dns-alias-mode",
		DocLabel:    "Configuration: DNS alias mode",
	},
	{
		ID:          "dns-persist-01",
		Title:       "dns-persist-01 (Standing TXT Record)",
		File:        "dns-persist-01.scfg",
		Summary:     "Authorize your ACME account once with a persistent _validation-persist.<domain> TXT record so renewals never need live DNS write access.",
		Details:     "Run gibcert dns-persist install once (or pass --print to publish manually), then let renewals proceed with zero DNS mutations.",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "dns-persist-01",
		DocLabel:    "Configuration: dns-persist-01",
	},
	{
		ID:          "dane-tlsa",
		Title:       "DANE / TLSA Automatic Rollover",
		File:        "dane-tlsa.scfg",
		Summary:     "Publish and rotate TLSA records alongside certificate renewals without breaking DANE validation.",
		Details:     "gibcert keeps a live key and a staged next key, pre-publishes the staged key's TLSA record for at least its TTL, promotes it on renewal, and cleans up retired records.",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "tlsa",
		DocLabel:    "Configuration: tlsa block",
	},
	{
		ID:          "ech-nginx",
		Title:       "TLS ECH (Encrypted Client Hello)",
		File:        "ech-nginx.scfg",
		Summary:     "Generate, rotate, deploy, and publish RFC 9849/9934 ECH keypairs and DNS HTTPS/SVCB records.",
		Details:     "Deploys current and retiring/standby .ech PEM files to NGINX (locally or over SSH) and reloads servers before publishing the updated ECHConfigList in DNS.",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "ech",
		DocLabel:    "Configuration: ech block",
	},
	{
		ID:          "onion-csr-01",
		Title:       "Tor v3 .onion Certificates (RFC 9799)",
		File:        "onion-csr-01.scfg",
		Summary:     "Issue ACME TLS certificates for Tor v3 .onion hidden services using onion-csr-01 and SOCKS5h proxy routing.",
		Details:     "Signs onion-csr-01 challenges and optional in-band onionCAA payloads using the hidden service Ed25519 key while routing ACME traffic through Tor.",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "onion-csr-01-and-onion-rfc-9799",
		DocLabel:    "Configuration: onion-csr-01 and onion",
	},
	{
		ID:       "remote-deploy",
		Title:    "Remote Deploy over SSH",
		File:     "remote-deploy.scfg",
		Summary:  "Issue certificates on one controller and push them to other machines using the system ssh binary and standalone gibcert-receive.",
		Details:  "Uses strict known-hosts verification, supports unprivileged deploy users with setgid directories, and runs per-target hooks on the remote host.",
		DocOut:   "docs/remote-deploy/index.html",
		DocLabel: "Remote Deploy Guide",
	},
	{
		ID:          "groups",
		Title:       "Groups & Coalesced Reloads",
		File:        "groups.scfg",
		Summary:     "Share account, challenge, and templated deploy paths across many certificates while reloading services once per run.",
		Details:     "Deploy paths expand {cert} and {name}. Identical reload commands across certificates are coalesced so nginx reloads a single time even if ten certificates renewed.",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "group",
		DocLabel:    "Configuration: group block",
	},
	{
		ID:          "failover",
		Title:       "CA Failover",
		File:        "failover.scfg",
		Summary:     "Fall back to alternate ACME issuers when the primary CA is down or rate-limited.",
		Details:     "The primary issuer is always tried first; backup issuers are tried in order only on failure, and the next renewal attempts the primary again.",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "certificate-failover",
		DocLabel:    "Configuration: Certificate failover",
	},
	{
		ID:          "local-ca",
		Title:       "Local CA (Private Certificates)",
		File:        "local-ca.scfg",
		Summary:     "Manage an internal certificate authority and issue private TLS certificates with the same declarative workflow.",
		Details:     "Stores the CA key and cert in gibcert state; export the root certificate with gibcert ca export internal.",
		DocOut:      "docs/configuration/index.html",
		DocFragment: "local-ca-notes",
		DocLabel:    "Configuration: Local CA Notes",
	},
}

var moreExamples = []struct {
	File    string
	Summary string
}{
	{File: "http-01-standalone.scfg", Summary: "Built-in standalone HTTP-01 listener on :80 when no web server is running."},
	{File: "tls-alpn-01.scfg", Summary: "Built-in standalone TLS-ALPN-01 listener on :443."},
	{File: "dns-rfc2136.scfg", Summary: "Built-in RFC 2136 / nsupdate DNS-01 driver with TSIG key."},
	{File: "dns-powerdns.scfg", Summary: "Built-in PowerDNS HTTP API DNS-01 driver."},
	{File: "dns-exec.scfg", Summary: "Generic external DNS-01 exec provider configuration."},
	{File: "dns-multiple-providers.scfg", Summary: "Route certificate names and TLSA records across multiple DNS providers by domain."},
	{File: "dependencies.scfg", Summary: "Ordering and gating certificates with requires and wants."},
}

type buildOptions struct {
	RepoDir     string
	OutDir      string
	BaseURL     string
	ReleasesAPI string
}

func main() {
	repoDir := flag.String("repo", "..", "path to the gibcert repository root")
	outDir := flag.String("out", "../build/site", "output directory for the built static site")
	baseURL := flag.String("base-url", "https://gibcert.fsky.io", "canonical base URL for metadata and sitemap")
	releasesAPI := flag.String("releases-api", defaultReleasesAPI, "Gitfield releases API URL (empty for offline fallback)")
	serveAddr := flag.String("serve", "", "optional listen address to serve the built site (e.g. 127.0.0.1:8080)")
	flag.Parse()

	opts := buildOptions{
		RepoDir:     *repoDir,
		OutDir:      *outDir,
		BaseURL:     *baseURL,
		ReleasesAPI: *releasesAPI,
	}
	if err := buildSite(opts); err != nil {
		log.Fatalf("error: %v", err)
	}
	fmt.Printf("built site in %s\n", *outDir)

	if *serveAddr != "" {
		fmt.Printf("serving %s on http://%s\n", *outDir, *serveAddr)
		srv := http.FileServer(http.Dir(*outDir))
		if err := http.ListenAndServe(*serveAddr, srv); err != nil {
			log.Fatalf("serve error: %v", err)
		}
	}
}

func buildSite(opts buildOptions) error {
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	repoDir := opts.RepoDir
	outDir := opts.OutDir

	if err := os.RemoveAll(outDir); err != nil {
		return fmt.Errorf("clean output dir: %w", err)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	tmpls, err := loadTemplates()
	if err != nil {
		return err
	}

	if err := copyStaticAssets(outDir); err != nil {
		return err
	}

	changelogRaw, err := os.ReadFile(filepath.Join(repoDir, "CHANGELOG.md"))
	if err != nil {
		return fmt.Errorf("read CHANGELOG.md: %w", err)
	}

	var releases releaseSummary
	if opts.ReleasesAPI != "" {
		fetched, fetchErr := fetchReleaseSummary(opts.ReleasesAPI, changelogRaw)
		if fetchErr != nil {
			fmt.Fprintf(os.Stderr, "warning: %v (falling back to static downloads page)\n", fetchErr)
		} else {
			releases = fetched
		}
	}

	mdToOut := make(map[string]string, len(markdownPages))
	for _, spec := range markdownPages {
		mdToOut[spec.Src] = spec.Out
	}

	var sitemapPaths []string

	// Render Homepage.
	homeOut := "index.html"
	homeBase := makePageBase("gibcert - Declarative TLS Certificate Manager", "Declarative TLS certificate manager for ACME and local CAs with atomic deployment, remote SSH deploy, and DANE/TLSA automation.", baseURL, homeOut, "home")
	homeBase.MarkdownHref = relativeURL(homeOut, llmsIndexOut)
	if err := renderTemplate(tmpls["home.html"], outDir, homeOut, homeData{
		pageBase: homeBase,
		Releases: releases,
	}); err != nil {
		return err
	}
	sitemapPaths = append(sitemapPaths, homeOut)

	// Render Downloads.
	dlOut := "downloads/index.html"
	if err := renderTemplate(tmpls["downloads.html"], outDir, dlOut, downloadsData{
		pageBase: makePageBase("Downloads - gibcert", "Download prebuilt static binaries, Debian packages, checksums, or build gibcert from source.", baseURL, dlOut, "downloads"),
		Releases: releases,
	}); err != nil {
		return err
	}
	sitemapPaths = append(sitemapPaths, dlOut)

	// Render Source.
	srcOut := "source/index.html"
	if err := renderTemplate(tmpls["source.html"], outDir, srcOut, sourceData{
		pageBase: makePageBase("Source - gibcert", "Canonical Gitfield repository, issue tracker, read-only mirrors, build instructions, and license for gibcert.", baseURL, srcOut, "source"),
	}); err != nil {
		return err
	}
	sitemapPaths = append(sitemapPaths, srcOut)

	// Render Examples.
	exOut := "examples/index.html"
	exData, err := loadExamplesData(repoDir, baseURL, exOut)
	if err != nil {
		return err
	}
	if err := renderTemplate(tmpls["examples.html"], outDir, exOut, exData); err != nil {
		return err
	}
	sitemapPaths = append(sitemapPaths, exOut)

	// Render Docs index.
	docsIdxOut := "docs/index.html"
	docsIdxBase := makePageBase("Documentation - gibcert", "Guides, configuration reference, CLI reference, remote deploy, DNS providers, and systemd setup for gibcert.", baseURL, docsIdxOut, "docs")
	docsIdxBase.MarkdownHref = relativeURL(docsIdxOut, llmsIndexOut)
	docsIdxBase.BodyClass = "page-docs"
	if err := renderTemplate(tmpls["docs-index.html"], outDir, docsIdxOut, docsIndexData{
		pageBase:      docsIdxBase,
		Sidebar:       buildDocSidebar(docsIdxOut),
		Groups:        buildDocGroups(docsIdxOut),
		Man1URL:       repoBranchBase + "docs/man/gibcert.1",
		ManReceiveURL: repoBranchBase + "docs/man/gibcert-receive.1",
		Man5URL:       repoBranchBase + "docs/man/gibcert.scfg.5",
		ExampleURL:    relativeURL(docsIdxOut, exOut),
	}); err != nil {
		return err
	}
	sitemapPaths = append(sitemapPaths, docsIdxOut)

	// Render all Markdown pages (docs/*.md, CHANGELOG.md, SECURITY.md).
	mdEngine := newMarkdownEngine()
	var docsSequence []docSpec
	for _, spec := range markdownPages {
		if spec.InDocsIndex {
			docsSequence = append(docsSequence, spec)
		}
	}

	llmsDocs := make([]llmsDoc, 0, len(markdownPages))
	for _, spec := range markdownPages {
		srcPath := filepath.Join(repoDir, filepath.FromSlash(spec.Src))
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			return fmt.Errorf("read %s: %w", spec.Src, err)
		}
		if spec.Src == "CHANGELOG.md" {
			raw = preprocessChangelog(raw)
		}
		mdOut := docMarkdownOut(spec.Out)
		llmsDocs = append(llmsDocs, llmsDoc{
			Spec:    spec,
			MDOut:   mdOut,
			Content: raw,
		})
		rendered, err := renderMarkdown(mdEngine, spec.Src, raw, mdToOut, spec.Out, spec.TOCMaxLevel)
		if err != nil {
			return err
		}

		heading := spec.Title
		if rendered.Title != "" {
			heading = rendered.Title
		}

		var prevLink, nextLink *docLink
		if spec.InDocsIndex {
			for i, d := range docsSequence {
				if d.Src != spec.Src {
					continue
				}
				if i > 0 {
					prevLink = &docLink{
						Title: docsSequence[i-1].Title,
						Href:  relativeURL(spec.Out, docsSequence[i-1].Out),
					}
				}
				if i+1 < len(docsSequence) {
					nextLink = &docLink{
						Title: docsSequence[i+1].Title,
						Href:  relativeURL(spec.Out, docsSequence[i+1].Out),
					}
				}
				break
			}
		}

		var toc []tocEntry
		minTOC := 3
		if spec.Src == "CHANGELOG.md" {
			minTOC = 1
		}
		if len(rendered.TOC) >= minTOC {
			toc = rendered.TOC
		}

		pageTitle := fmt.Sprintf("%s - gibcert", spec.Title)
		base := makePageBase(pageTitle, spec.Summary, baseURL, spec.Out, spec.NavSection)
		base.MarkdownHref = relativeURL(spec.Out, mdOut)
		var sidebar []docGroup
		showPagesSidebar := spec.InDocsIndex
		showTOCSidebar := (spec.InDocsIndex || spec.Src == "CHANGELOG.md") && len(toc) > 0
		tocLabel := "On this page"
		if spec.Src == "CHANGELOG.md" {
			tocLabel = "Releases"
		}

		if showPagesSidebar {
			sidebar = buildDocSidebar(spec.Out)
			if showTOCSidebar {
				base.BodyClass = "page-docs has-toc"
			} else {
				base.BodyClass = "page-docs"
			}
		} else if showTOCSidebar {
			base.BodyClass = "page-toc"
		}

		data := docPageData{
			pageBase:         base,
			Heading:          heading,
			Breadcrumb:       spec.InDocsIndex,
			DocsIndexHref:    relativeURL(spec.Out, docsIdxOut),
			ShowPagesSidebar: showPagesSidebar,
			ShowTOCSidebar:   showTOCSidebar,
			TOCLabel:         tocLabel,
			Sidebar:          sidebar,
			TOC:              toc,
			TOCOpen:          len(toc) > 0 && len(toc) <= 10,
			Body:             rendered.Body,
			Prev:             prevLink,
			Next:             nextLink,
			SourcePath:       spec.Src,
			SourceURL:        repoBranchBase + spec.Src,
		}
		if err := renderTemplate(tmpls["doc.html"], outDir, spec.Out, data); err != nil {
			return err
		}
		sitemapPaths = append(sitemapPaths, spec.Out)
	}

	if err := writeLLMSFiles(outDir, baseURL, llmsDocs, exData); err != nil {
		return err
	}

	if err := writeMetadataFiles(outDir, baseURL, sitemapPaths); err != nil {
		return err
	}

	if err := verifySite(outDir, baseURL); err != nil {
		return err
	}
	return nil
}

func makePageBase(title, description, baseURL, outRel, activeSection string) pageBase {
	root := rootPrefix(outRel)
	canonical := canonicalURL(baseURL, outRel)

	homeHref := "./"
	if root != "" {
		homeHref = root
	}

	nav := []navItem{
		{Label: "Home", Href: homeHref, Active: activeSection == "home"},
		{Label: "Docs", Href: root + "docs/", Active: activeSection == "docs"},
		{Label: "Downloads", Href: root + "downloads/", Active: activeSection == "downloads"},
		{Label: "Source", Href: root + "source/", Active: activeSection == "source"},
	}

	return pageBase{
		Title:       title,
		Description: description,
		Canonical:   canonical,
		Root:        root,
		Nav:         nav,
		RepoURL:     repoURL,
		ReleasesURL: releasesURL,
		GibdnsURL:   gibdnsURL,
		GitHubURL:   githubURL,
		OpenGitURL:  openGitURL,
		FSKYURL:     fskyURL,
	}
}

func rootPrefix(outRel string) string {
	dir := path.Dir(outRel)
	if dir == "." || dir == "" {
		return ""
	}
	depth := len(strings.Split(dir, "/"))
	return strings.Repeat("../", depth)
}

func canonicalURL(baseURL, outRel string) string {
	if baseURL == "" {
		return ""
	}
	if outRel == "index.html" {
		return baseURL + "/"
	}
	if strings.HasSuffix(outRel, "/index.html") {
		return baseURL + "/" + strings.TrimSuffix(outRel, "index.html")
	}
	return baseURL + "/" + outRel
}

func buildDocGroups(fromOutRel string) []docGroup {
	byGroup := make(map[string][]docLink)
	for _, spec := range markdownPages {
		if !spec.InDocsIndex {
			continue
		}
		byGroup[spec.Group] = append(byGroup[spec.Group], docLink{
			Title:   spec.Title,
			Href:    relativeURL(fromOutRel, spec.Out),
			Summary: spec.Summary,
			Active:  fromOutRel == spec.Out,
		})
	}
	var groups []docGroup
	for _, name := range docGroupOrder {
		if items := byGroup[name]; len(items) > 0 {
			groups = append(groups, docGroup{Name: name, Items: items})
		}
	}
	return groups
}

func buildDocSidebar(fromOutRel string) []docGroup {
	groups := []docGroup{
		{
			Items: []docLink{
				{
					Title:  "Overview",
					Href:   relativeURL(fromOutRel, "docs/index.html"),
					Active: fromOutRel == "docs/index.html",
				},
			},
		},
	}
	groups = append(groups, buildDocGroups(fromOutRel)...)
	groups = append(groups, docGroup{
		Name: "Project",
		Items: []docLink{
			{Title: "Examples", Href: relativeURL(fromOutRel, "examples/index.html")},
			{Title: "Changelog", Href: relativeURL(fromOutRel, "changelog/index.html")},
			{Title: "Security", Href: relativeURL(fromOutRel, "security/index.html")},
		},
	})
	return groups
}

func loadExamplesData(repoDir, baseURL, outRel string) (examplesData, error) {
	var rendered []renderedExample
	for _, ex := range curatedExamples {
		fullPath := filepath.Join(repoDir, "contrib", "examples", ex.File)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return examplesData{}, fmt.Errorf("read example %s: %w", ex.File, err)
		}
		docHref := relativeURL(outRel, ex.DocOut)
		if ex.DocFragment != "" {
			docHref += "#" + ex.DocFragment
		}
		rendered = append(rendered, renderedExample{
			exampleSpec: ex,
			DocHref:     docHref,
			Code:        stripLeadingComments(string(raw)),
			SourceURL:   repoBranchBase + "contrib/examples/" + ex.File,
		})
	}

	var more []extraExample
	for _, m := range moreExamples {
		fullPath := filepath.Join(repoDir, "contrib", "examples", m.File)
		if _, err := os.Stat(fullPath); err != nil {
			return examplesData{}, fmt.Errorf("stat extra example %s: %w", m.File, err)
		}
		more = append(more, extraExample{
			File:      m.File,
			Summary:   m.Summary,
			SourceURL: repoBranchBase + "contrib/examples/" + m.File,
		})
	}

	base := makePageBase("Configuration Examples - gibcert", "Annotated gibcert.scfg examples for HTTP-01, DNS-01, alias zones, dns-persist-01, DANE/TLSA, remote SSH deploy, groups, CA failover, and local CAs.", baseURL, outRel, "examples")
	base.MarkdownHref = relativeURL(outRel, examplesMD)
	base.BodyClass = "page-toc"

	return examplesData{
		pageBase: base,
		Examples: rendered,
		More:     more,
		RepoDir:  repoBranchBase + "contrib/examples",
	}, nil
}

// stripLeadingComments removes the top contiguous comment header from an example
// .scfg file while preserving inline comments inside the configuration itself.
func stripLeadingComments(src string) string {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	i := 0
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			i++
			continue
		}
		break
	}
	return strings.TrimRight(strings.Join(lines[i:], "\n"), "\n")
}

func loadTemplates() (map[string]*template.Template, error) {
	pages := []string{
		"home.html",
		"downloads.html",
		"source.html",
		"examples.html",
		"docs-index.html",
		"doc.html",
	}
	result := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		t, err := template.ParseFS(embeddedFS, "templates/base.html", "templates/docs-sidebar.html", "templates/"+page)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", page, err)
		}
		result[page] = t
	}
	return result, nil
}

func renderTemplate(t *template.Template, outDir, outRel string, data any) error {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "base", data); err != nil {
		return fmt.Errorf("render %s: %w", outRel, err)
	}
	dest := filepath.Join(outDir, filepath.FromSlash(outRel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("mkdir for %s: %w", outRel, err)
	}
	if err := os.WriteFile(dest, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outRel, err)
	}
	return nil
}

func copyStaticAssets(outDir string) error {
	return fs.WalkDir(embeddedFS, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := embeddedFS.ReadFile(p)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(p, "static/")
		dest := filepath.Join(outDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dest, data, 0o644)
	})
}

func writeMetadataFiles(outDir, baseURL string, sitemapPaths []string) error {
	if baseURL == "" {
		return nil
	}

	robots := fmt.Sprintf("User-agent: *\nAllow: /\n\nSitemap: %s/sitemap.xml\n", baseURL)
	if err := os.WriteFile(filepath.Join(outDir, "robots.txt"), []byte(robots), 0o644); err != nil {
		return fmt.Errorf("write robots.txt: %w", err)
	}

	var sm strings.Builder
	sm.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	sm.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, p := range sitemapPaths {
		sm.WriteString("  <url><loc>")
		sm.WriteString(template.HTMLEscapeString(canonicalURL(baseURL, p)))
		sm.WriteString("</loc></url>\n")
	}
	sm.WriteString("</urlset>\n")
	if err := os.WriteFile(filepath.Join(outDir, "sitemap.xml"), []byte(sm.String()), 0o644); err != nil {
		return fmt.Errorf("write sitemap.xml: %w", err)
	}
	return nil
}
