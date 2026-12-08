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
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

const defaultReleasesAPI = "https://gitfield.org/api/v1/repos/fsky/gibcert/releases?limit=20"

type apiRelease struct {
	TagName     string     `json:"tag_name"`
	Name        string     `json:"name"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	PublishedAt time.Time  `json:"published_at"`
	HTMLURL     string     `json:"html_url"`
	Assets      []apiAsset `json:"assets"`
}

type apiAsset struct {
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	DownloadURL string `json:"browser_download_url"`
}

type releaseAsset struct {
	Platform    string
	Arch        string
	Format      string
	Name        string
	DownloadURL string
	SizeText    string
	SHA256      string
	sortKey     int
}

type releaseInfo struct {
	Tag          string
	Version      string
	Published    string
	Prerelease   bool
	HTMLURL      string
	ChecksumsURL string
	Assets       []releaseAsset
	Changelog    template.HTML
	ChangelogID  string
}

type releaseSummary struct {
	Stable     *releaseInfo
	Prerelease *releaseInfo
}

func (r releaseSummary) HasReleases() bool {
	return r.Stable != nil || r.Prerelease != nil
}

func fetchReleaseSummary(apiURL string, changelogSrc []byte) (releaseSummary, error) {
	if strings.TrimSpace(apiURL) == "" {
		return releaseSummary{}, nil
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(apiURL)
	if err != nil {
		return releaseSummary{}, fmt.Errorf("fetch releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return releaseSummary{}, fmt.Errorf("fetch releases: HTTP %d", resp.StatusCode)
	}

	var raw []apiRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return releaseSummary{}, fmt.Errorf("decode releases: %w", err)
	}

	return selectReleases(raw, client, changelogSrc)
}

func selectReleases(raw []apiRelease, client *http.Client, changelogSrc []byte) (releaseSummary, error) {
	var published []apiRelease
	for _, r := range raw {
		if r.Draft || r.TagName == "" {
			continue
		}
		published = append(published, r)
	}
	sort.SliceStable(published, func(i, j int) bool {
		return published[i].PublishedAt.After(published[j].PublishedAt)
	})

	var stableRaw, preRaw *apiRelease
	for i := range published {
		r := &published[i]
		if !r.Prerelease && stableRaw == nil {
			stableRaw = r
		}
		if r.Prerelease && preRaw == nil {
			preRaw = r
		}
	}

	// Only expose a prerelease channel if it is newer than the latest stable release.
	if stableRaw != nil && preRaw != nil && !preRaw.PublishedAt.After(stableRaw.PublishedAt) {
		preRaw = nil
	}

	var summary releaseSummary
	if stableRaw != nil {
		info, err := buildReleaseInfo(*stableRaw, client, changelogSrc)
		if err != nil {
			return releaseSummary{}, err
		}
		summary.Stable = &info
	}
	if preRaw != nil {
		info, err := buildReleaseInfo(*preRaw, client, changelogSrc)
		if err != nil {
			return releaseSummary{}, err
		}
		summary.Prerelease = &info
	}
	return summary, nil
}

func buildReleaseInfo(r apiRelease, client *http.Client, changelogSrc []byte) (releaseInfo, error) {
	info := releaseInfo{
		Tag:        r.TagName,
		Version:    strings.TrimPrefix(r.TagName, "v"),
		Prerelease: r.Prerelease,
		HTMLURL:    r.HTMLURL,
	}
	if !r.PublishedAt.IsZero() {
		info.Published = r.PublishedAt.UTC().Format("2006-01-02")
	}
	if info.HTMLURL == "" {
		info.HTMLURL = fmt.Sprintf("%s/releases/tag/%s", repoURL, r.TagName)
	}

	checksums := make(map[string]string)
	for _, a := range r.Assets {
		if a.Name == "checksums.txt" {
			info.ChecksumsURL = a.DownloadURL
			if client != nil && a.DownloadURL != "" {
				if parsed, err := fetchChecksums(client, a.DownloadURL); err == nil {
					checksums = parsed
				}
			}
			break
		}
	}

	for _, a := range r.Assets {
		if a.Name == "checksums.txt" {
			continue
		}
		asset := classifyAsset(a, checksums[a.Name])
		info.Assets = append(info.Assets, asset)
	}

	sort.SliceStable(info.Assets, func(i, j int) bool {
		if info.Assets[i].sortKey != info.Assets[j].sortKey {
			return info.Assets[i].sortKey < info.Assets[j].sortKey
		}
		return info.Assets[i].Name < info.Assets[j].Name
	})

	if len(changelogSrc) > 0 {
		sectionMD, headingID := extractReleaseChangelog(changelogSrc, info.Version)
		if sectionMD != "" {
			plainMD := goldmark.New(goldmark.WithExtensions(
				extension.Table,
				extension.Strikethrough,
				extension.TaskList,
			))
			var buf bytes.Buffer
			if err := plainMD.Convert([]byte(sectionMD), &buf); err == nil {
				info.Changelog = template.HTML(buf.String())
				info.ChangelogID = headingID
			}
		}
	}

	return info, nil
}

func fetchChecksums(client *http.Client, url string) (map[string]string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return parseChecksums(string(body)), nil
}

func parseChecksums(text string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.TrimSpace(fields[0])
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if sum != "" && name != "" {
			out[name] = sum
		}
	}
	return out
}

func classifyAsset(a apiAsset, sha string) releaseAsset {
	res := releaseAsset{
		Name:        a.Name,
		DownloadURL: a.DownloadURL,
		SizeText:    formatBytes(a.Size),
		SHA256:      sha,
		sortKey:     900,
	}

	osName := ""
	arch := ""
	switch {
	case strings.HasSuffix(a.Name, ".deb"):
		res.Format = ".deb"
		base := strings.TrimSuffix(a.Name, ".deb")
		parts := strings.Split(base, "_")
		if len(parts) >= 2 {
			arch = parts[len(parts)-1]
			osName = parts[len(parts)-2]
		}
		res.Platform = "Debian / Ubuntu"
		res.Arch = arch
		res.sortKey = 10 + archRank(arch)
		return res
	case strings.HasSuffix(a.Name, ".rpm"):
		res.Format = ".rpm"
		base := strings.TrimSuffix(a.Name, ".rpm")
		parts := strings.Split(base, "_")
		if len(parts) >= 2 {
			arch = parts[len(parts)-1]
			osName = parts[len(parts)-2]
		}
		res.Platform = "Fedora / RHEL"
		res.Arch = arch
		res.sortKey = 13 + archRank(arch)
		return res
	case strings.HasSuffix(a.Name, ".apk"):
		res.Format = ".apk"
		base := strings.TrimSuffix(a.Name, ".apk")
		parts := strings.Split(base, "_")
		if len(parts) >= 2 {
			arch = parts[len(parts)-1]
			osName = parts[len(parts)-2]
		}
		res.Platform = "Alpine Linux"
		res.Arch = arch
		res.sortKey = 16 + archRank(arch)
		return res
	case strings.HasSuffix(a.Name, ".tar.gz"):
		res.Format = ".tar.gz"
		base := strings.TrimSuffix(a.Name, ".tar.gz")
		parts := strings.Split(base, "-")
		if len(parts) >= 2 {
			arch = parts[len(parts)-1]
			osName = parts[len(parts)-2]
		}
	}

	label, rank := platformDisplay(osName)
	res.Platform = label
	res.Arch = arch
	res.sortKey = rank + archRank(arch)
	return res
}

func platformDisplay(osName string) (string, int) {
	switch osName {
	case "linux":
		return "Linux", 20
	case "darwin":
		return "macOS", 30
	case "freebsd":
		return "FreeBSD", 40
	case "openbsd":
		return "OpenBSD", 50
	case "netbsd":
		return "NetBSD", 60
	case "dragonfly":
		return "DragonFly BSD", 70
	case "windows":
		return "Windows", 80
	case "illumos":
		return "illumos", 90
	case "solaris":
		return "Solaris", 100
	case "plan9":
		return "Plan 9", 110
	default:
		if osName == "" {
			return "Other", 500
		}
		return osName, 500
	}
}

func archRank(arch string) int {
	switch arch {
	case "amd64":
		return 1
	case "arm64":
		return 2
	default:
		return 9
	}
}

func formatBytes(n int64) string {
	if n <= 0 {
		return ""
	}
	const mib = 1024 * 1024
	const kib = 1024
	if n >= mib {
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	}
	if n >= kib {
		return fmt.Sprintf("%.0f KiB", float64(n)/float64(kib))
	}
	return fmt.Sprintf("%d B", n)
}

// extractReleaseChangelog pulls the body of a single version section from
// CHANGELOG.md along with its generated changelog heading anchor ID.
func extractReleaseChangelog(source []byte, version string) (string, string) {
	lines := strings.Split(strings.ReplaceAll(string(source), "\r\n", "\n"), "\n")
	var out []string
	var headingID string
	inSection := false

	for _, line := range lines {
		if strings.HasPrefix(line, "## ") {
			if inSection {
				break
			}
			if m := changelogReleaseRe.FindStringSubmatch(line); m != nil {
				ver := strings.TrimSpace(m[1])
				if strings.TrimPrefix(ver, "v") == strings.TrimPrefix(version, "v") {
					inSection = true
					headingID = slugifyGitHub(strings.TrimPrefix(line, "## "))
					continue
				}
			}
			continue
		}
		if !inSection {
			continue
		}
		if changelogRefDefRe.MatchString(line) {
			continue
		}
		out = append(out, line)
	}

	return strings.TrimSpace(strings.Join(out, "\n")), headingID
}
