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

// Package receive implements the remote end of cross-machine deployment. A
// controller runs "gibcert-receive" on the target host over SSH, writes one
// JSON Envelope to its stdin, and reads one JSON Response from its stdout. The
// receiver enforces its local Policy, applies the request with the same
// staging, rollback, and hook code as a local deploy, and runs as the user it
// was started as. It never escalates: the files it writes are limited to what
// that user may write and what its Policy permits.
//
// Stdout carries only the Response, which also carries warnings. Hook output
// goes to stderr.
package receive

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"os/user"
	"runtime"
	"strings"

	"gitfield.org/fsky/gibcert/internal/buildinfo"
	"gitfield.org/fsky/gibcert/internal/deployapply"
)

// ProtocolVersion is the wire protocol version. The sender and the receiver
// must agree exactly; a mismatch is reported instead of guessed around.
//
// Version 3 corresponds to the standalone gibcert-receive binary with
// digest-only OpCheck dry-runs and receiver-side policy enforcement.
const ProtocolVersion = 3

// maxEnvelopeBytes bounds the request a receiver reads, so a misbehaving
// sender cannot make it buffer without limit.
const maxEnvelopeBytes = 32 << 20

// Operations.
const (
	// OpHello reports the receiver's version and identity and changes nothing.
	OpHello = "hello"
	// OpApply installs the request.
	OpApply = "apply"
	// OpCheck stages the request and discards it: nothing is installed and no
	// hook runs, but every policy rule and permission the apply needs is
	// exercised. Files may carry SHA-256 digests instead of raw key material.
	OpCheck = "check"
)

// Error codes.
const (
	CodeProtocol   = "protocol"
	CodeInvalid    = "invalid"
	CodeDenied     = "denied"
	CodePermission = "permission"
	CodeFailed     = "failed"
)

// Envelope is the request a controller sends.
type Envelope struct {
	Protocol int                  `json:"protocol"`
	Op       string               `json:"op"`
	Request  *deployapply.Request `json:"request,omitempty"`
}

// Response is the receiver's single reply. Changed lists the kinds that were
// installed, or would be by a check; it is also set on a failure that happened
// after the files were installed, such as a failed after hook.
type Response struct {
	Protocol int      `json:"protocol"`
	OK       bool     `json:"ok"`
	Error    *Error   `json:"error,omitempty"`
	Hello    *Hello   `json:"hello,omitempty"`
	Changed  []string `json:"changed,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Error describes why a request failed.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// Hello identifies a receiver.
type Hello struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	UID     int    `json:"uid"`
	User    string `json:"user,omitempty"`
}

// Serve handles one request read from in, writes the Response to out, and
// returns the process exit status. Hook output goes to errOut.
func Serve(in io.Reader, out, errOut io.Writer, policy Policy) int {
	resp := handle(in, errOut, os.Geteuid(), os.Getenv, policy)
	resp.Protocol = ProtocolVersion
	if err := json.NewEncoder(out).Encode(resp); err != nil {
		fmt.Fprintf(errOut, "gibcert-receive: write response: %v\n", err)
		return 1
	}
	if !resp.OK {
		return 1
	}
	return 0
}

func fail(code, format string, args ...any) Response {
	return Response{Error: &Error{Code: code, Message: fmt.Sprintf(format, args...)}}
}

func handle(in io.Reader, errOut io.Writer, euid int, getenv func(string) string, policy Policy) Response {
	if err := policy.Validate(); err != nil {
		return fail(CodeInvalid, "receiver policy: %v", err)
	}
	if err := refuseEscalation(euid, getenv); err != nil {
		return fail(CodeDenied, "%v", err)
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxEnvelopeBytes+1))
	if err != nil {
		return fail(CodeInvalid, "read request: %v", err)
	}
	if len(raw) > maxEnvelopeBytes {
		return fail(CodeInvalid, "request exceeds %d bytes", maxEnvelopeBytes)
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return fail(CodeInvalid, "decode request: %v", err)
	}
	if env.Protocol != ProtocolVersion {
		return fail(CodeProtocol, "sender speaks protocol %d, this gibcert-receive %s speaks %d; install a matching gibcert-receive on this host",
			env.Protocol, buildinfo.Version, ProtocolVersion)
	}
	switch env.Op {
	case OpHello:
		return Response{OK: true, Hello: hello(euid)}
	case OpApply, OpCheck:
		return apply(env, errOut, euid, policy)
	default:
		return fail(CodeInvalid, "unknown operation %q", env.Op)
	}
}

func apply(env Envelope, errOut io.Writer, euid int, policy Policy) Response {
	req := env.Request
	if req == nil {
		return fail(CodeInvalid, "%s requires a request", env.Op)
	}
	if req.Cert == "" || req.Target == "" {
		return fail(CodeInvalid, "request needs a certificate and a target name")
	}
	if err := req.Validate(); err != nil {
		return fail(CodeInvalid, "%v", err)
	}
	if err := policy.Check(*req); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return fail(CodePermission, "%v (gibcert-receive runs as uid %d)", err, euid)
		}
		return fail(CodeDenied, "%v", err)
	}
	// The request is complete: finish or roll back the installation even if
	// the connection drops or the receiver is asked to stop.
	defer holdSignals()()
	hookOut := hookWriter{errOut}
	var warnings bytes.Buffer
	res, err := deployapply.Apply(*req, deployapply.ApplyOptions{
		Out:            &warnings,
		HookStdout:     hookOut,
		HookStderr:     hookOut,
		DryRun:         env.Op == OpCheck,
		RefuseSymlinks: true,
	})
	var resp Response
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			resp = fail(CodePermission, "%v (gibcert-receive runs as uid %d)", err, euid)
		} else {
			resp = fail(CodeFailed, "%v", err)
		}
	} else {
		resp.OK = true
	}
	resp.Changed = res.Changed
	resp.Warnings = strings.Split(strings.TrimRight(warnings.String(), "\n"), "\n")
	if len(resp.Warnings) == 1 && resp.Warnings[0] == "" {
		resp.Warnings = nil
	}
	return resp
}

// hookWriter forwards hook output and never fails. Being no *os.File, it makes
// hooks write into a pipe instead of inheriting the receiver's stderr, so a
// hook that leaves a process running in the background does not hold the SSH
// session open; swallowing errors keeps a dropped connection from turning a
// successful hook into a failed one.
type hookWriter struct{ w io.Writer }

func (h hookWriter) Write(p []byte) (int, error) {
	_, _ = h.w.Write(p)
	return len(p), nil
}

// catchSignals delivers sigs to a channel that is drained and otherwise
// ignored, until the returned function is called.
func catchSignals(sigs ...os.Signal) (release func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, sigs...)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-c:
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(c)
		close(done)
	}
}

func hello(euid int) *Hello {
	h := &Hello{Version: buildinfo.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, UID: euid}
	if u, err := user.Current(); err == nil {
		h.User = u.Username
	}
	return h
}

// refuseEscalation rejects a receiver started as root through sudo or doas.
// The receiver may execute hook commands the sender names, so root reached
// through a sudo rule for it would be an unrestricted root shell for anyone
// holding the deploy key. Logging in as root directly is an explicit decision
// to trust the controller with root and is allowed. This is a guard against a
// risky setup, not a security boundary: it cannot stop a user who already has
// root.
func refuseEscalation(euid int, getenv func(string) string) error {
	if euid != 0 {
		return nil
	}
	if getenv("SUDO_USER") != "" || getenv("DOAS_USER") != "" {
		return errors.New("gibcert-receive does not run under sudo or doas; connect as the user that should own the deployed files, or as root directly")
	}
	return nil
}
