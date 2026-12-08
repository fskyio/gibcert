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
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	llmsIndexOut = "llms.txt"
	llmsFullOut  = "llms-full.txt"
	examplesMD   = "examples.md"
)

type llmsDoc struct {
	Spec    docSpec
	MDOut   string
	Content []byte
}

func docMarkdownOut(htmlOut string) string {
	return strings.TrimSuffix(htmlOut, "/index.html") + ".md"
}

func llmsURL(baseURL, outRel string) string {
	if baseURL != "" {
		return canonicalURL(baseURL, outRel)
	}
	if outRel == "index.html" {
		return "./"
	}
	if strings.HasSuffix(outRel, "/index.html") {
		return strings.TrimSuffix(outRel, "index.html")
	}
	return outRel
}

func renderExamplesMarkdown(exData examplesData) []byte {
	var b strings.Builder
	b.WriteString("# Configuration Examples\n\n")
	b.WriteString("gibcert uses the `scfg` format: brace-delimited blocks, whitespace-separated directives, and quotes only when values contain spaces. ")
	b.WriteString("Every configuration below is pulled from `contrib/examples/` in the repository.\n")

	for _, ex := range exData.Examples {
		b.WriteString("\n## ")
		b.WriteString(ex.Title)
		b.WriteString("\n\n")
		b.WriteString(ex.Summary)
		if ex.Details != "" {
			b.WriteByte(' ')
			b.WriteString(ex.Details)
		}
		b.WriteString("\n\n")
		fmt.Fprintf(&b, "- Source: [`contrib/examples/%s`](%s)\n", ex.File, ex.SourceURL)
		docTarget := docMarkdownOut(ex.DocOut)
		if ex.DocFragment != "" {
			docTarget += "#" + ex.DocFragment
		}
		fmt.Fprintf(&b, "- Docs: [%s](%s)\n\n", ex.DocLabel, docTarget)
		b.WriteString("```scfg\n")
		b.WriteString(ex.Code)
		b.WriteString("\n```\n")
	}

	if len(exData.More) > 0 {
		b.WriteString("\n## More Examples\n\n")
		for _, m := range exData.More {
			fmt.Fprintf(&b, "- [`%s`](%s): %s\n", m.File, m.SourceURL, m.Summary)
		}
	}

	b.WriteString("\nSee also the [Configuration Reference](docs/configuration.md) for every supported block and directive.\n")
	return []byte(b.String())
}

func renderLLMSIndex(baseURL string, docs []llmsDoc) []byte {
	var b strings.Builder
	b.WriteString("# gibcert\n\n")
	b.WriteString("> Declarative TLS certificate manager for ACME and local CAs with atomic deployment, remote SSH deploy, DANE/TLSA automation, and TLS ECH.\n\n")
	b.WriteString("gibcert is configured declaratively in `gibcert.scfg` using the `scfg` format (brace-delimited blocks, whitespace-separated directives). ")
	b.WriteString("The core workflow is `gibcert check` to validate configuration, `gibcert plan` to preview pending actions offline, `gibcert apply` to reconcile accounts, certificates, deployments, TLSA, and ECH, and `gibcert renew` for unattended runs. ")
	b.WriteString("Remote SSH deployment uses the standalone `gibcert-receive` binary; external DNS providers use `gibdns` over the exec protocol.\n\n")
	fmt.Fprintf(&b, "For single-file ingestion of the core documentation, examples, and security guide, fetch [llms-full.txt](%s).\n", llmsURL(baseURL, llmsFullOut))

	byGroup := make(map[string][]llmsDoc)
	var optionalDocs []llmsDoc
	for _, doc := range docs {
		if doc.Spec.InDocsIndex {
			byGroup[doc.Spec.Group] = append(byGroup[doc.Spec.Group], doc)
		} else {
			optionalDocs = append(optionalDocs, doc)
		}
	}

	for _, group := range docGroupOrder {
		items := byGroup[group]
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n\n", group)
		for _, doc := range items {
			fmt.Fprintf(&b, "- [%s](%s): %s\n", doc.Spec.Title, llmsURL(baseURL, doc.MDOut), doc.Spec.Summary)
		}
	}

	b.WriteString("\n## Examples\n\n")
	fmt.Fprintf(&b, "- [Configuration Examples](%s): Annotated gibcert.scfg examples for HTTP-01, DNS-01, alias zones, dns-persist-01, DANE/TLSA, TLS ECH, Tor .onion, remote SSH deploy, groups, CA failover, and local CAs.\n", llmsURL(baseURL, examplesMD))

	b.WriteString("\n## Optional\n\n")
	for _, doc := range optionalDocs {
		fmt.Fprintf(&b, "- [%s](%s): %s\n", doc.Spec.Title, llmsURL(baseURL, doc.MDOut), doc.Spec.Summary)
	}
	fmt.Fprintf(&b, "- [Full Documentation Bundle](%s): Single-file Markdown concatenation of the core documentation guides, configuration examples, and security model.\n", llmsURL(baseURL, llmsFullOut))
	fmt.Fprintf(&b, "- [Downloads](%s): Prebuilt static binaries, Debian packages, SHA-256 checksums, and build instructions.\n", llmsURL(baseURL, "downloads/index.html"))
	fmt.Fprintf(&b, "- [Source Repository](%s): Canonical Gitfield repository, issue tracker, and manpages (`gibcert(1)`, `gibcert-receive(1)`, `gibcert.scfg(5)`).\n", repoURL)

	return []byte(b.String())
}

func renderLLMSFull(baseURL string, docs []llmsDoc, examplesContent []byte) []byte {
	var b strings.Builder
	b.WriteString("# gibcert - Full Documentation\n\n")
	b.WriteString("> Declarative TLS certificate manager for ACME and local CAs with atomic deployment, remote SSH deploy, DANE/TLSA automation, and TLS ECH.\n\n")
	fmt.Fprintf(&b, "Index: %s\n", llmsURL(baseURL, llmsIndexOut))

	writeSection := func(outRel string, content []byte) {
		b.WriteString("\n---\n\n")
		fmt.Fprintf(&b, "Source: %s\n\n", llmsURL(baseURL, outRel))
		b.WriteString(strings.TrimSpace(string(content)))
		b.WriteByte('\n')
	}

	for _, doc := range docs {
		if doc.Spec.InDocsIndex {
			writeSection(doc.MDOut, doc.Content)
		}
	}
	writeSection(examplesMD, examplesContent)
	for _, doc := range docs {
		if doc.Spec.Src == "SECURITY.md" {
			writeSection(doc.MDOut, doc.Content)
		}
	}

	return []byte(b.String())
}

func writeLLMSFiles(outDir, baseURL string, docs []llmsDoc, exData examplesData) error {
	for _, doc := range docs {
		if err := writeOutputFile(outDir, doc.MDOut, doc.Content); err != nil {
			return err
		}
	}

	examplesContent := renderExamplesMarkdown(exData)
	if err := writeOutputFile(outDir, examplesMD, examplesContent); err != nil {
		return err
	}

	indexContent := renderLLMSIndex(baseURL, docs)
	if err := writeOutputFile(outDir, llmsIndexOut, indexContent); err != nil {
		return err
	}

	fullContent := renderLLMSFull(baseURL, docs, examplesContent)
	if err := writeOutputFile(outDir, llmsFullOut, fullContent); err != nil {
		return err
	}

	return nil
}

func writeOutputFile(outDir, outRel string, data []byte) error {
	dest := filepath.Join(outDir, filepath.FromSlash(outRel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("mkdir for %s: %w", outRel, err)
	}
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outRel, err)
	}
	return nil
}
