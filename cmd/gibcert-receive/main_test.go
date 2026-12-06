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

//go:build !windows && !plan9

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/deployapply"
	"gitfield.org/fsky/gibcert/internal/receive"
)

func TestRunVersionAndHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--version"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("--version code=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "gibcert-receive") {
		t.Fatalf("--version output = %q", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--help"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("--help code=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "--allow-dir") {
		t.Fatalf("--help output = %q", errOut.String())
	}
}

func TestRunRejectsInvalidFlagsAndPolicy(t *testing.T) {
	for name, args := range map[string][]string{
		"positional arg":        {"extra"},
		"relative allow-dir":    {"--allow-dir", "relative/dir"},
		"empty allow-hook":      {"--allow-hook", ""},
		"no-hooks + allow-hook": {"--no-hooks", "--allow-hook", "true"},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(args, strings.NewReader(""), &out, &errOut); code != 2 {
				t.Fatalf("args %v: code=%d want 2 (stderr=%q)", args, code, errOut.String())
			}
		})
	}
}

func TestRunEnforcesAllowDirAndHookFlags(t *testing.T) {
	root := t.TempDir()
	allowed := filepath.Join(root, "allowed")
	denied := filepath.Join(root, "denied")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(denied, 0o755); err != nil {
		t.Fatal(err)
	}

	req := deployapply.Request{
		Cert:   "example.com",
		Target: "nginx",
		Files: []deployapply.File{
			{Kind: "fullchain", Path: filepath.Join(allowed, "fullchain.pem"), Data: []byte("cert")},
		},
		After: "echo ok",
	}
	body, err := json.Marshal(receive.Envelope{
		Protocol: receive.ProtocolVersion,
		Op:       receive.OpApply,
		Request:  &req,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Disallowed by --no-hooks.
	var out, errOut bytes.Buffer
	if code := run([]string{"--allow-dir", allowed, "--no-hooks"}, bytes.NewReader(body), &out, &errOut); code != 1 {
		t.Fatalf("--no-hooks code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var resp receive.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Error == nil || resp.Error.Code != receive.CodeDenied {
		t.Fatalf("resp = %+v, err=%v; want denied", resp, err)
	}

	// Allowed with matching --allow-hook.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--allow-dir", allowed, "--allow-hook", "echo ok"}, bytes.NewReader(body), &out, &errOut); code != 0 {
		t.Fatalf("allowed code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if got, err := os.ReadFile(filepath.Join(allowed, "fullchain.pem")); err != nil || string(got) != "cert" {
		t.Fatalf("installed file = %q, %v", got, err)
	}
}
