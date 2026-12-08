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
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

var (
	idAttrRe   = regexp.MustCompile(`\bid="([^"]+)"`)
	hrefAttrRe = regexp.MustCompile(`\bhref="([^"]+)"`)
)

// verifySite checks that every relative href across all generated HTML pages
// points to an existing output file, that every #fragment matches an id on the
// target page, and that llms.txt and emitted Markdown files have valid links.
func verifySite(outDir, baseURL string) error {
	idsByPage := make(map[string]map[string]struct{})
	hrefsByPage := make(map[string][]string)
	files := make(map[string]struct{})
	var mdFiles []string

	err := filepath.WalkDir(outDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(outDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		files[rel] = struct{}{}

		if strings.HasSuffix(rel, ".md") {
			mdFiles = append(mdFiles, rel)
			return nil
		}
		if !strings.HasSuffix(rel, ".html") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		ids := make(map[string]struct{})
		for _, m := range idAttrRe.FindAllSubmatch(data, -1) {
			ids[string(m[1])] = struct{}{}
		}
		idsByPage[rel] = ids

		var hrefs []string
		for _, m := range hrefAttrRe.FindAllSubmatch(data, -1) {
			hrefs = append(hrefs, string(m[1]))
		}
		hrefsByPage[rel] = hrefs
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk generated site: %w", err)
	}

	var problems []string
	for page, hrefs := range hrefsByPage {
		pageDir := path.Dir(page)
		for _, href := range hrefs {
			if href == "" ||
				strings.HasPrefix(href, "http://") ||
				strings.HasPrefix(href, "https://") ||
				strings.HasPrefix(href, "mailto:") ||
				strings.HasPrefix(href, "xmpp:") ||
				strings.HasPrefix(href, "data:") {
				continue
			}

			linkPath, fragment, hasFrag := strings.Cut(href, "#")
			var target string
			switch {
			case linkPath == "":
				target = page
			case strings.HasSuffix(linkPath, "/"):
				target = path.Clean(path.Join(pageDir, linkPath, "index.html"))
			default:
				target = path.Clean(path.Join(pageDir, linkPath))
			}

			if strings.HasPrefix(target, "../") || target == ".." {
				problems = append(problems, fmt.Sprintf("%s: link %q escapes site root", page, href))
				continue
			}

			if _, ok := files[target]; !ok {
				// Also allow directory links without trailing slash if index.html exists.
				alt := path.Join(target, "index.html")
				if _, okAlt := files[alt]; okAlt {
					target = alt
				} else {
					problems = append(problems, fmt.Sprintf("%s: broken link %q (missing %s)", page, href, target))
					continue
				}
			}

			if hasFrag && fragment != "" {
				ids, ok := idsByPage[target]
				if !ok {
					problems = append(problems, fmt.Sprintf("%s: link %q targets non-HTML file %s with fragment", page, href, target))
					continue
				}
				if _, ok := ids[fragment]; !ok {
					problems = append(problems, fmt.Sprintf("%s: broken anchor %q (id %q not found in %s)", page, href, fragment, target))
				}
			}
		}
	}

	problems = append(problems, verifyLLMSAndMarkdown(outDir, strings.TrimRight(baseURL, "/"), files, mdFiles)...)

	if len(problems) > 0 {
		return fmt.Errorf("site verification failed:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

func verifyLLMSAndMarkdown(outDir, baseURL string, files map[string]struct{}, mdFiles []string) []string {
	var problems []string
	mdEngine := newMarkdownEngine()

	for _, req := range []string{llmsIndexOut, llmsFullOut} {
		if _, ok := files[req]; !ok {
			problems = append(problems, fmt.Sprintf("missing required output %s", req))
		}
	}

	if _, ok := files[llmsIndexOut]; ok {
		raw, err := os.ReadFile(filepath.Join(outDir, llmsIndexOut))
		if err != nil {
			problems = append(problems, fmt.Sprintf("read %s: %v", llmsIndexOut, err))
		} else {
			if !strings.HasPrefix(string(raw), "# ") {
				problems = append(problems, fmt.Sprintf("%s must start with an H1 heading", llmsIndexOut))
			}
			for _, dest := range extractMarkdownLinks(mdEngine, raw) {
				if p := checkSiteLink(llmsIndexOut, dest, baseURL, files); p != "" {
					problems = append(problems, p)
				}
			}
		}
	}

	for _, mdRel := range mdFiles {
		raw, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(mdRel)))
		if err != nil {
			problems = append(problems, fmt.Sprintf("read %s: %v", mdRel, err))
			continue
		}
		for _, dest := range extractMarkdownLinks(mdEngine, raw) {
			if p := checkSiteLink(mdRel, dest, baseURL, files); p != "" {
				problems = append(problems, p)
			}
		}
	}

	return problems
}

func extractMarkdownLinks(md goldmark.Markdown, source []byte) []string {
	doc := md.Parser().Parse(text.NewReader(source))
	var links []string
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if link, ok := n.(*ast.Link); ok {
			links = append(links, string(link.Destination))
		}
		return ast.WalkContinue, nil
	})
	return links
}

func checkSiteLink(sourceRel, dest, baseURL string, files map[string]struct{}) string {
	if dest == "" || strings.HasPrefix(dest, "#") ||
		strings.HasPrefix(dest, "mailto:") || strings.HasPrefix(dest, "xmpp:") {
		return ""
	}

	var relLink string
	fromDir := path.Dir(sourceRel)
	switch {
	case baseURL != "" && strings.HasPrefix(dest, baseURL+"/"):
		relLink = strings.TrimPrefix(dest, baseURL+"/")
		fromDir = "."
	case baseURL != "" && dest == baseURL:
		relLink = "index.html"
		fromDir = "."
	case strings.HasPrefix(dest, "http://") || strings.HasPrefix(dest, "https://"):
		return ""
	default:
		relLink = dest
	}

	linkPath, _, _ := strings.Cut(relLink, "#")
	if linkPath == "" {
		return ""
	}

	var target string
	if strings.HasSuffix(linkPath, "/") {
		target = path.Clean(path.Join(fromDir, linkPath, "index.html"))
	} else {
		target = path.Clean(path.Join(fromDir, linkPath))
	}

	if strings.HasPrefix(target, "../") || target == ".." {
		return fmt.Sprintf("%s: link %q escapes site root", sourceRel, dest)
	}
	if _, ok := files[target]; ok {
		return ""
	}
	if _, ok := files[path.Join(target, "index.html")]; ok {
		return ""
	}
	return fmt.Sprintf("%s: broken link %q (missing %s)", sourceRel, dest, target)
}
