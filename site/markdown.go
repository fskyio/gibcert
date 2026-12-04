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
	"fmt"
	"html/template"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	extast "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

type tocEntry struct {
	Level int
	Text  string
	ID    string
}

type renderedMarkdown struct {
	Title string
	Body  template.HTML
	TOC   []tocEntry
}

// githubIDs generates GitHub/Forgejo-compatible heading IDs so existing
// cross-document fragment links in docs/*.md resolve cleanly.
type githubIDs struct {
	used map[string]int
}

func newGitHubIDs() *githubIDs {
	return &githubIDs{used: make(map[string]int)}
}

func slugifyGitHub(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune(r)
		case unicode.IsSpace(r):
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "section"
	}
	return res
}

func (g *githubIDs) Generate(value []byte, _ ast.NodeKind) []byte {
	base := slugifyGitHub(string(value))
	if count, exists := g.used[base]; exists {
		for {
			count++
			candidate := fmt.Sprintf("%s-%d", base, count)
			if _, taken := g.used[candidate]; !taken {
				g.used[base] = count
				g.used[candidate] = 0
				return []byte(candidate)
			}
		}
	}
	g.used[base] = 0
	return []byte(base)
}

func (g *githubIDs) Put(value []byte) {
	id := string(value)
	if _, exists := g.used[id]; !exists {
		g.used[id] = 0
	}
}

// siteHTMLRenderer wraps tables in a scrollable container and adds permalink
// anchors to h2/h3 headings.
type siteHTMLRenderer struct {
	html.Config
}

func newSiteHTMLRenderer() renderer.NodeRenderer {
	return &siteHTMLRenderer{
		Config: html.NewConfig(),
	}
}

func (r *siteHTMLRenderer) RegisterFuncs(reg renderer.NodeRendererFuncRegisterer) {
	reg.Register(ast.KindHeading, r.renderHeading)
	reg.Register(extast.KindTable, r.renderTable)
}

func (r *siteHTMLRenderer) renderHeading(w util.BufWriter, _ []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	n := node.(*ast.Heading)
	if entering {
		_, _ = fmt.Fprintf(w, "<h%d", n.Level)
		if n.Attributes() != nil {
			html.RenderAttributes(w, node, html.HeadingAttributeFilter)
		}
		_ = w.WriteByte('>')
		return ast.WalkContinue, nil
	}
	if n.Level >= 2 && n.Level <= 3 {
		if idAttr, ok := n.AttributeString("id"); ok {
			if idBytes, ok := idAttr.([]byte); ok && len(idBytes) > 0 {
				_, _ = fmt.Fprintf(w, ` <a class="anchor" href="#%s" aria-label="Link to section">#</a>`,
					template.HTMLEscapeString(string(idBytes)))
			}
		}
	}
	_, _ = fmt.Fprintf(w, "</h%d>\n", n.Level)
	return ast.WalkContinue, nil
}

func (r *siteHTMLRenderer) renderTable(w util.BufWriter, _ []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	if entering {
		_, _ = w.WriteString(`<div class="table-wrap"><table`)
		if node.Attributes() != nil {
			html.RenderAttributes(w, node, extension.TableAttributeFilter)
		}
		_, _ = w.WriteString(">\n")
		return ast.WalkContinue, nil
	}
	_, _ = w.WriteString("</table></div>\n")
	return ast.WalkContinue, nil
}

func newMarkdownEngine() goldmark.Markdown {
	return goldmark.New(
		goldmark.WithExtensions(
			extension.Table,
			extension.Strikethrough,
			extension.TaskList,
		),
		goldmark.WithParserOptions(
			parser.WithAutoHeadingID(),
		),
		goldmark.WithRendererOptions(
			renderer.WithNodeRenderers(
				util.Prioritized(newSiteHTMLRenderer(), 100),
			),
		),
	)
}

func extractNodeText(n ast.Node, source []byte) string {
	var b strings.Builder
	_ = ast.Walk(n, func(cur ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch v := cur.(type) {
		case *ast.Text:
			b.Write(v.Segment.Value(source))
			if v.SoftLineBreak() {
				b.WriteByte(' ')
			}
		case *ast.String:
			b.Write(v.Value)
		case *ast.CodeSpan:
			for c := v.FirstChild(); c != nil; c = c.NextSibling() {
				if t, ok := c.(*ast.Text); ok {
					b.Write(t.Segment.Value(source))
				}
			}
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	return strings.TrimSpace(b.String())
}

// tocLabel shortens long CLI synopsis headings such as
// "gibcert prune [--certs] ..." to "gibcert prune" for compact sidebar display
// without altering the rendered heading text or its anchor ID.
func tocLabel(heading string) string {
	if !strings.HasPrefix(heading, "gibcert ") {
		return heading
	}
	cut := len(heading)
	for _, marker := range []string{" [", " (", " <", " --"} {
		if idx := strings.Index(heading, marker); idx > 0 && idx < cut {
			cut = idx
		}
	}
	return strings.TrimSpace(heading[:cut])
}

var (
	changelogReleaseRe = regexp.MustCompile(`^## \[([^\]]+)\](.*)$`)
	changelogRefDefRe  = regexp.MustCompile(`^\[[^\]]+\]:\s+https?://`)
)

// preprocessChangelog removes the Keep-a-Changelog intro paragraphs and the
// Unreleased section, and rewrites release headings to link directly to their
// gitfield release tag pages via reference links (keeping heading IDs clean).
func preprocessChangelog(source []byte) []byte {
	lines := strings.Split(strings.ReplaceAll(string(source), "\r\n", "\n"), "\n")
	var out []string
	var refDefs []string
	out = append(out, "# Changelog", "")

	seenReleaseSection := false
	skipSection := true

	for _, line := range lines {
		if strings.HasPrefix(line, "## ") {
			if m := changelogReleaseRe.FindStringSubmatch(line); m != nil {
				ver := strings.TrimSpace(m[1])
				if strings.EqualFold(ver, "unreleased") {
					skipSection = true
					continue
				}
				seenReleaseSection = true
				skipSection = false
				tag := ver
				if !strings.HasPrefix(tag, "v") {
					tag = "v" + tag
				}
				refDefs = append(refDefs, fmt.Sprintf("[%s]: %s/releases/tag/%s", ver, repoURL, tag))
				out = append(out, line)
				continue
			}

			heading := strings.TrimSpace(strings.TrimPrefix(line, "## "))
			if strings.EqualFold(heading, "unreleased") {
				skipSection = true
				continue
			}
			seenReleaseSection = true
			skipSection = false
			out = append(out, line)
			continue
		}

		if !seenReleaseSection || skipSection {
			continue
		}
		if changelogRefDefRe.MatchString(line) {
			continue
		}
		out = append(out, line)
	}

	body := strings.TrimRight(strings.Join(out, "\n"), "\n")
	if len(refDefs) > 0 {
		body += "\n\n" + strings.Join(refDefs, "\n")
	}
	return []byte(body + "\n")
}

func relativeURL(fromOutRel, toOutRel string) string {
	fromDir := path.Dir(fromOutRel)
	toDir := path.Dir(toOutRel)
	toBase := path.Base(toOutRel)

	if fromDir == toDir {
		if toBase == "index.html" {
			return "./"
		}
		return toBase
	}

	var fromParts []string
	if fromDir != "." && fromDir != "" {
		fromParts = strings.Split(fromDir, "/")
	}
	var toParts []string
	if toDir != "." && toDir != "" {
		toParts = strings.Split(toDir, "/")
	}

	common := 0
	for common < len(fromParts) && common < len(toParts) && fromParts[common] == toParts[common] {
		common++
	}

	var rel []string
	for i := common; i < len(fromParts); i++ {
		rel = append(rel, "..")
	}
	rel = append(rel, toParts[common:]...)
	if toBase == "index.html" {
		if len(rel) == 0 {
			return "./"
		}
		return strings.Join(rel, "/") + "/"
	}
	rel = append(rel, toBase)
	return strings.Join(rel, "/")
}

func renderMarkdown(md goldmark.Markdown, srcRel string, source []byte, mdToOut map[string]string, outRel string, tocMaxLevel int) (renderedMarkdown, error) {
	ctx := parser.NewContext(parser.WithIDs(newGitHubIDs()))
	doc := md.Parser().Parse(text.NewReader(source), parser.WithContext(ctx))

	var result renderedMarkdown
	var firstH1 ast.Node

	var rewriteErr error
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch v := n.(type) {
		case *ast.Heading:
			if v.Level == 1 && firstH1 == nil {
				result.Title = extractNodeText(v, source)
				firstH1 = v
				return ast.WalkSkipChildren, nil
			}
			if v.Level >= 2 && v.Level <= tocMaxLevel {
				id := ""
				if attr, ok := v.AttributeString("id"); ok {
					if idBytes, ok := attr.([]byte); ok {
						id = string(idBytes)
					}
				}
				if id != "" {
					result.TOC = append(result.TOC, tocEntry{
						Level: v.Level,
						Text:  tocLabel(extractNodeText(v, source)),
						ID:    id,
					})
				}
			}
		case *ast.Link:
			dest := string(v.Destination)
			rewritten, err := rewriteMarkdownLink(srcRel, outRel, dest, mdToOut)
			if err != nil {
				rewriteErr = err
				return ast.WalkStop, nil
			}
			v.Destination = []byte(rewritten)
		}
		return ast.WalkContinue, nil
	})
	if rewriteErr != nil {
		return renderedMarkdown{}, rewriteErr
	}

	if firstH1 != nil && firstH1.Parent() != nil {
		firstH1.Parent().RemoveChild(firstH1.Parent(), firstH1)
	}

	var buf bytes.Buffer
	if err := md.Renderer().Render(&buf, source, doc); err != nil {
		return renderedMarkdown{}, fmt.Errorf("render %s: %w", srcRel, err)
	}
	result.Body = template.HTML(buf.String())
	return result, nil
}

func rewriteMarkdownLink(srcRel, outRel, dest string, mdToOut map[string]string) (string, error) {
	if dest == "" || strings.HasPrefix(dest, "#") ||
		strings.HasPrefix(dest, "http://") || strings.HasPrefix(dest, "https://") ||
		strings.HasPrefix(dest, "mailto:") || strings.HasPrefix(dest, "xmpp:") {
		return dest, nil
	}

	linkPath, fragment, hasFrag := strings.Cut(dest, "#")
	if !strings.HasSuffix(linkPath, ".md") {
		return dest, nil
	}

	resolvedSrc := path.Clean(path.Join(path.Dir(srcRel), linkPath))
	targetOut, ok := mdToOut[resolvedSrc]
	if !ok {
		return "", fmt.Errorf("%s: unmapped markdown link %q (resolved to %q)", srcRel, dest, resolvedSrc)
	}

	rel := relativeURL(outRel, targetOut)
	if hasFrag {
		return rel + "#" + fragment, nil
	}
	return rel, nil
}
