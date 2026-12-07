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

package receive

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/deployapply"
)

func envelope(t *testing.T, env Envelope) *bytes.Reader {
	t.Helper()
	if env.Protocol == 0 {
		env.Protocol = ProtocolVersion
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

func request(dir string) deployapply.Request {
	mode := fs.FileMode(0o640)
	return deployapply.Request{
		Cert:   "example.com",
		Target: "web",
		Files: []deployapply.File{
			{Kind: "fullchain", Path: filepath.Join(dir, "fullchain.pem"), Data: []byte("fullchain")},
			{Kind: "key", Path: filepath.Join(dir, "privkey.pem"), Data: []byte("key")},
		},
		Mode: &mode,
	}
}

func decode(t *testing.T, stdout string) Response {
	t.Helper()
	var resp Response
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("stdout is not one response: %v: %q", err, stdout)
	}
	if dec.More() {
		t.Fatalf("stdout holds more than one JSON value: %q", stdout)
	}
	return resp
}

func TestServeApplyKeepsStdoutToTheResponse(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "hook.log")
	req := request(dir)
	req.After = `echo hook-chatter; echo "$GIBCERT_EVENT:$GIBCERT_CHANGED" > ` + log

	var stdout, stderr bytes.Buffer
	code := Serve(envelope(t, Envelope{Op: OpApply, Request: &req}), &stdout, &stderr, Policy{})
	if code != 0 {
		t.Fatalf("Serve = %d, stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	resp := decode(t, stdout.String())
	if !resp.OK || strings.Join(resp.Changed, ",") != "fullchain,key" {
		t.Fatalf("response = %+v, want ok with fullchain,key changed", resp)
	}
	if !strings.Contains(stderr.String(), "hook-chatter") {
		t.Fatalf("hook output missing from stderr: %q", stderr.String())
	}
	if got, _ := os.ReadFile(log); string(got) != "after-deploy:fullchain,key\n" {
		t.Fatalf("hook saw %q", got)
	}
	info, err := os.Stat(filepath.Join(dir, "privkey.pem"))
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("key = %v, %v; want mode 0640", info, err)
	}
}

func TestServeReturnsWarningsAndInstalledKindsOnHookFailure(t *testing.T) {
	dir := t.TempDir()
	req := request(dir)
	req.Mode = nil
	req.After = "echo hook broke >&2; exit 3"
	var stdout, stderr bytes.Buffer
	if code := Serve(envelope(t, Envelope{Op: OpApply, Request: &req}), &stdout, &stderr, Policy{}); code == 0 {
		t.Fatal("Serve succeeded although the after hook failed")
	}
	resp := decode(t, stdout.String())
	if resp.OK || resp.Error == nil || strings.Join(resp.Changed, ",") != "fullchain,key" {
		t.Fatalf("response = %+v, want failure listing the installed kinds", resp)
	}
	if len(resp.Warnings) != 2 || !strings.HasPrefix(resp.Warnings[0], "warning: ") {
		t.Fatalf("warnings = %q, want one per created file", resp.Warnings)
	}
	if !strings.Contains(stderr.String(), "hook broke") || strings.Contains(stderr.String(), "warning") {
		t.Fatalf("stderr = %q, want hook output only", stderr.String())
	}
}

func TestServeApplyECHKinds(t *testing.T) {
	dir := t.TempDir()
	mode := fs.FileMode(0o640)
	req := deployapply.Request{
		Cert:   "ech:edge",
		Target: "nginx",
		Files: []deployapply.File{
			{Kind: "ech-current", Path: filepath.Join(dir, "current.ech"), Data: []byte("cur")},
			{Kind: "ech-previous", Path: filepath.Join(dir, "previous.ech"), Data: []byte("prev")},
		},
		Mode: &mode,
	}
	var stdout, stderr bytes.Buffer
	if code := Serve(envelope(t, Envelope{Op: OpApply, Request: &req}), &stdout, &stderr, Policy{}); code != 0 {
		t.Fatalf("Serve = %d, stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	resp := decode(t, stdout.String())
	if !resp.OK || resp.Protocol != ProtocolVersion || strings.Join(resp.Changed, ",") != "ech-current,ech-previous" {
		t.Fatalf("response = %+v", resp)
	}
}

func TestServeDoesNotLetBackgroundedHooksHoldItsOutput(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	req := request(t.TempDir())
	req.After = "echo started; sleep 30 &"
	var stdout bytes.Buffer
	start := time.Now()
	code := Serve(envelope(t, Envelope{Op: OpApply, Request: &req}), &stdout, w, Policy{})
	w.Close()
	if code != 0 || time.Since(start) > 20*time.Second {
		t.Fatalf("Serve = %d after %v: %s", code, time.Since(start), stdout.String())
	}
	// The background process must not have inherited the stderr the SSH
	// session waits on: with the receiver's copy closed, it reaches EOF.
	done := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	select {
	case b := <-done:
		if !strings.Contains(string(b), "started") {
			t.Fatalf("stderr = %q, want hook output", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a backgrounded hook process still holds the receiver's stderr")
	}
}

func TestServeCheckStagesWithoutInstalling(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "hook.log")
	req := request(dir)
	req.After = "touch " + log
	digestReq := req.DigestOnly()

	var stdout, stderr bytes.Buffer
	if code := Serve(envelope(t, Envelope{Op: OpCheck, Request: &digestReq}), &stdout, &stderr, Policy{}); code != 0 {
		t.Fatalf("Serve = %d, stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	resp := decode(t, stdout.String())
	if !resp.OK || len(resp.Changed) != 2 {
		t.Fatalf("response = %+v, want two changed kinds", resp)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("check left files behind: %v", entries)
	}
}

func TestServeEnforcesPolicyAllowDirsAndHooks(t *testing.T) {
	root := t.TempDir()
	allowed := filepath.Join(root, "tls")
	sibling := filepath.Join(root, "tls-evil")
	outside := filepath.Join(root, "outside")
	for _, d := range []string{allowed, sibling, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	escapeLink := filepath.Join(allowed, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}

	policy := Policy{
		AllowDirs:  []string{allowed},
		AllowHooks: []string{"echo reload-ok"},
	}

	// Allowed subdirectory (even non-existent yet) + allowed hook succeeds.
	okReq := request(filepath.Join(allowed, "example.com"))
	okReq.After = "echo reload-ok"
	var stdout, stderr bytes.Buffer
	if code := Serve(envelope(t, Envelope{Op: OpApply, Request: &okReq}), &stdout, &stderr, policy); code != 0 {
		t.Fatalf("allowed apply failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	for name, tc := range map[string]struct {
		policy Policy
		op     string
		req    func() deployapply.Request
	}{
		"outside dir": {
			policy: policy,
			op:     OpApply,
			req:    func() deployapply.Request { return request(outside) },
		},
		"prefix sibling dir": {
			policy: policy,
			op:     OpApply,
			req:    func() deployapply.Request { return request(sibling) },
		},
		"dot-dot traversal": {
			policy: policy,
			op:     OpApply,
			req: func() deployapply.Request {
				r := request(allowed)
				r.Files[0].Path = allowed + "/../outside/fullchain.pem"
				return r
			},
		},
		"parent symlink escape": {
			policy: policy,
			op:     OpApply,
			req:    func() deployapply.Request { return request(escapeLink) },
		},
		"symlink dot-dot escape": {
			policy: policy,
			op:     OpApply,
			req: func() deployapply.Request {
				r := request(allowed)
				r.Files[0].Path = escapeLink + "/../pwned.pem"
				return r
			},
		},
		"exact allowed dir as file": {
			policy: policy,
			op:     OpApply,
			req: func() deployapply.Request {
				r := request(allowed)
				r.Files = []deployapply.File{{Kind: "fullchain", Path: allowed, Data: []byte("x")}}
				return r
			},
		},
		"disallowed hook on apply": {
			policy: policy,
			op:     OpApply,
			req: func() deployapply.Request {
				r := request(allowed)
				r.After = "echo evil"
				return r
			},
		},
		"disallowed hook on check": {
			policy: policy,
			op:     OpCheck,
			req: func() deployapply.Request {
				r := request(allowed).DigestOnly()
				r.After = "echo evil"
				return r
			},
		},
		"no-hooks rejects after hook": {
			policy: Policy{AllowDirs: []string{allowed}, NoHooks: true},
			op:     OpApply,
			req: func() deployapply.Request {
				r := request(allowed)
				r.After = "echo reload-ok"
				return r
			},
		},
		"no-hooks rejects on check": {
			policy: Policy{AllowDirs: []string{allowed}, NoHooks: true},
			op:     OpCheck,
			req: func() deployapply.Request {
				r := request(allowed).DigestOnly()
				r.After = "echo reload-ok"
				return r
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			req := tc.req()
			var out, errOut bytes.Buffer
			if code := Serve(envelope(t, Envelope{Op: tc.op, Request: &req}), &out, &errOut, tc.policy); code == 0 {
				t.Fatalf("Serve accepted policy-violating request: %s", out.String())
			}
			resp := decode(t, out.String())
			if resp.OK || resp.Error == nil || resp.Error.Code != CodeDenied {
				t.Fatalf("resp = %+v, want denied", resp)
			}
		})
	}
}

func TestServeRejectsUntrustedRequests(t *testing.T) {
	dir := t.TempDir()
	good := func() deployapply.Request { return request(dir) }
	loose := fs.FileMode(0o644)
	for name, tc := range map[string]struct {
		env  func() Envelope
		code string
	}{
		"relative path": {func() Envelope {
			r := good()
			r.Files[0].Path = "fullchain.pem"
			return Envelope{Op: OpApply, Request: &r}
		}, CodeInvalid},
		"world readable key": {func() Envelope {
			r := good()
			r.Mode = &loose
			return Envelope{Op: OpApply, Request: &r}
		}, CodeInvalid},
		"before without after": {func() Envelope {
			r := good()
			r.Before = "true"
			return Envelope{Op: OpApply, Request: &r}
		}, CodeInvalid},
		"duplicate destination": {func() Envelope {
			r := good()
			r.Files[1].Path = r.Files[0].Path
			return Envelope{Op: OpApply, Request: &r}
		}, CodeInvalid},
		"digest-only on apply": {func() Envelope {
			r := good().DigestOnly()
			return Envelope{Op: OpApply, Request: &r}
		}, CodeFailed},
		"missing request": {func() Envelope { return Envelope{Op: OpApply} }, CodeInvalid},
		"unknown op":      {func() Envelope { return Envelope{Op: "shell"} }, CodeInvalid},
		"newer protocol": {func() Envelope {
			return Envelope{Protocol: ProtocolVersion + 1, Op: OpHello}
		}, CodeProtocol},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := Serve(envelope(t, tc.env()), &stdout, &stderr, Policy{}); code == 0 {
				t.Fatal("Serve accepted the request")
			}
			resp := decode(t, stdout.String())
			if resp.OK || resp.Error == nil || resp.Error.Code != tc.code {
				t.Fatalf("response = %+v, want error code %q", resp, tc.code)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Fatalf("rejected request touched the filesystem: %v", entries)
			}
		})
	}
}

func TestServeRejectsMalformedInput(t *testing.T) {
	for name, in := range map[string]string{
		"not json":      "hello",
		"unknown field": `{"protocol":3,"op":"hello","sudo":true}`,
		"empty":         "",
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := Serve(strings.NewReader(in), &stdout, &stderr, Policy{}); code == 0 {
				t.Fatal("Serve accepted malformed input")
			}
			if resp := decode(t, stdout.String()); resp.Error == nil || resp.Error.Code != CodeInvalid {
				t.Fatalf("response = %+v, want invalid", resp)
			}
		})
	}
}

func TestRefuseEscalation(t *testing.T) {
	env := func(pairs ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(pairs); i += 2 {
			m[pairs[i]] = pairs[i+1]
		}
		return func(k string) string { return m[k] }
	}
	for name, tc := range map[string]struct {
		euid    int
		getenv  func(string) string
		refused bool
	}{
		"root through sudo":     {0, env("SUDO_USER", "deploy"), true},
		"root through doas":     {0, env("DOAS_USER", "deploy"), true},
		"root login":            {0, env(), false},
		"unprivileged":          {1001, env(), false},
		"stray variable":        {1001, env("SUDO_USER", "deploy"), false},
		"windows style euid":    {-1, env("SUDO_USER", "deploy"), false},
		"root with empty value": {0, env("SUDO_USER", ""), false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := refuseEscalation(tc.euid, tc.getenv); (err != nil) != tc.refused {
				t.Fatalf("refuseEscalation = %v, refused %v", err, tc.refused)
			}
		})
	}
	resp := handle(strings.NewReader(""), &bytes.Buffer{}, 0, env("SUDO_USER", "deploy"), Policy{})
	if resp.OK || resp.Error.Code != CodeDenied {
		t.Fatalf("handle under sudo = %+v, want denied", resp)
	}
}

func TestServeNeverFollowsDestinationSymlinks(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("root only"), 0o600); err != nil {
		t.Fatal(err)
	}
	req := request(dir)
	if err := os.Symlink(secret, req.Files[0].Path); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := Serve(envelope(t, Envelope{Op: OpApply, Request: &req}), &stdout, &stderr, Policy{}); code == 0 {
		t.Fatal("Serve replaced a symlink destination")
	}
	if resp := decode(t, stdout.String()); resp.Error == nil || !strings.Contains(resp.Error.Message, "symbolic link") {
		t.Fatalf("response = %+v, want symbolic link refusal", resp)
	}
	if got, _ := os.ReadFile(secret); string(got) != "root only" {
		t.Fatalf("symlink target changed: %q", got)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".gibcert-") {
			t.Fatalf("staging file left behind: %s", e.Name())
		}
	}
}

func TestServeClassifiesPermissionFailures(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	req := request(locked).DigestOnly()
	var stdout, stderr bytes.Buffer
	if code := Serve(envelope(t, Envelope{Op: OpCheck, Request: &req}), &stdout, &stderr, Policy{}); code == 0 {
		t.Fatal("Serve wrote into a read-only directory")
	}
	resp := decode(t, stdout.String())
	if resp.Error == nil || resp.Error.Code != CodePermission || !strings.Contains(resp.Error.Message, "runs as uid") {
		t.Fatalf("response = %+v, want permission error naming the uid", resp)
	}
}

func TestServeHello(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Serve(envelope(t, Envelope{Op: OpHello}), &stdout, &stderr, Policy{}); code != 0 {
		t.Fatalf("Serve = %d: %s", code, stdout.String())
	}
	resp := decode(t, stdout.String())
	if !resp.OK || resp.Hello == nil || resp.Hello.UID != os.Geteuid() || resp.Hello.OS == "" {
		t.Fatalf("hello = %+v", resp)
	}
}
