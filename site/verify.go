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
)

var (
	idAttrRe   = regexp.MustCompile(`\bid="([^"]+)"`)
	hrefAttrRe = regexp.MustCompile(`\bhref="([^"]+)"`)
)

// verifySite checks that every relative href across all generated HTML pages
// points to an existing output file and that every #fragment matches an id on
// the target page.
func verifySite(outDir string) error {
	idsByPage := make(map[string]map[string]struct{})
	hrefsByPage := make(map[string][]string)
	files := make(map[string]struct{})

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

	if len(problems) > 0 {
		return fmt.Errorf("site verification failed:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}
