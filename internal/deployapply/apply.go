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

package deployapply

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/subenv"
)

const HookAPIVersion = "1"

type Result struct {
	Target string
	// Host names the remote host the target was installed on. Empty means this
	// machine.
	Host    string
	Changed []string
}

// Label names the deploy target, qualified as "target@host" when it ran on a
// remote host.
func (r Result) Label() string {
	if r.Host == "" {
		return r.Target
	}
	return r.Target + "@" + r.Host
}

// ApplyOptions controls how Apply reports and what it is allowed to do.
type ApplyOptions struct {
	// Out receives warnings; nil discards them.
	Out io.Writer
	// HookStdout and HookStderr receive hook output; nil means the process's
	// own stdout and stderr. A receiver whose stdout carries a protocol must
	// redirect both.
	HookStdout io.Writer
	HookStderr io.Writer
	// DryRun reads the destinations and reports which kinds would change,
	// probing permissions with an empty file but creating no directories,
	// writing no material, installing nothing, and running no hooks.
	DryRun bool
	// RefuseSymlinks makes a destination that is a symbolic link an error
	// instead of being replaced.
	RefuseSymlinks bool
}

// Apply installs req on this machine: it stages every changed file and its
// attributes, runs the before hook, replaces the files by atomic renames, and
// runs the after hook. Failures roll back earlier replacements and run the
// after hook for recovery.
func Apply(req Request, opts ApplyOptions) (Result, error) {
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.HookStdout == nil {
		opts.HookStdout = os.Stdout
	}
	if opts.HookStderr == nil {
		opts.HookStderr = os.Stderr
	}
	if err := req.Validate(); err != nil {
		return Result{}, err
	}
	if !opts.DryRun {
		for _, f := range req.Files {
			if f.SHA256 != "" && len(f.Data) == 0 {
				return Result{}, fmt.Errorf("%s: digest-only file is only valid for dry-run checks", f.Kind)
			}
		}
	}
	staged := stagedDeploy{refuseSymlinks: opts.RefuseSymlinks, dryRun: opts.DryRun}
	defer staged.cleanup()
	if err := staged.prepare(req, opts.Out); err != nil {
		return Result{}, fmt.Errorf("stage: %w", err)
	}
	if opts.DryRun {
		return staged.result, nil
	}
	beforeAttempted := req.Before != "" && len(staged.result.Changed) != 0
	recoverHook := func() error {
		if !beforeAttempted {
			return nil
		}
		if err := runHook(req.After, "rollback-deploy", req, staged.result, opts); err != nil {
			return fmt.Errorf("recovery hook: %w", err)
		}
		return nil
	}
	if err := runHook(req.Before, "before-deploy", req, staged.result, opts); err != nil {
		return Result{}, errors.Join(fmt.Errorf("before hook: %w", err), recoverHook())
	}
	if err := staged.install(); err != nil {
		rollbackErr := staged.rollback()
		var hookErr error
		if rollbackErr == nil {
			hookErr = recoverHook()
		}
		return Result{}, errors.Join(err, rollbackErr, hookErr)
	}
	hookChanged := hookChangedKinds(staged.result.Changed, req.Unseen)
	if err := runHook(req.After, "after-deploy", req, Result{Target: req.Target, Changed: hookChanged}, opts); err != nil {
		// The files are installed: report them so callers still treat the
		// material as changed.
		return staged.result, fmt.Errorf("after hook: %w", err)
	}
	return staged.result, nil
}

// DesiredMode computes the mode a deployed file gets: explicit when non-nil,
// else the mode of existing, else defaultMode. An inherited private-key mode
// loses other-access and execute bits; group access is kept.
func DesiredMode(defaultMode fs.FileMode, existing os.FileInfo, explicit *fs.FileMode) (fs.FileMode, error) {
	if explicit != nil {
		mode := *explicit
		if defaultMode == 0o600 && mode&0o117 != 0 {
			return 0, fmt.Errorf("private-key mode must not permit other access or execution, got %#o", mode)
		}
		return mode, nil
	}
	if existing == nil {
		return defaultMode, nil
	}
	mode := existing.Mode().Perm()
	if defaultMode == 0o600 {
		mode &^= 0o117
	}
	return mode, nil
}

// hookChangedKinds returns the kinds the after hook is told changed: the kinds
// that were rewritten, then the kinds the sender never saw installed.
func hookChangedKinds(changed, unseen []string) []string {
	seen := map[string]bool{}
	var kinds []string
	for _, kind := range slices.Concat(changed, unseen) {
		if !seen[kind] {
			seen[kind] = true
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// hookWaitDelay bounds how long Apply waits for a hook's output once the hook
// has exited, so a background process it started that still holds a pipe to
// a non-file writer cannot block the deploy.
var hookWaitDelay = 5 * time.Second

func runHook(command, event string, req Request, r Result, opts ApplyOptions) error {
	if command == "" || len(r.Changed) == 0 {
		return nil
	}
	cmd := shellCommand(command)
	extra := []string{
		"GIBCERT_HOOK_API=" + HookAPIVersion,
		"GIBCERT_EVENT=" + event,
		"GIBCERT_CERT=" + req.Cert,
		"GIBCERT_DEPLOY_TARGET=" + req.Target,
		"GIBCERT_CHANGED=" + strings.Join(r.Changed, ","),
	}
	for _, k := range FileKinds {
		if path := req.FileByKind(k.Name).Path; path != "" {
			extra = append(extra, k.HookEnv+"="+path)
		}
	}
	cmd.Env = subenv.Hook(extra...)
	cmd.Stdout = opts.HookStdout
	cmd.Stderr = opts.HookStderr
	cmd.WaitDelay = hookWaitDelay
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		fmt.Fprintf(opts.Out, "warning: %s hook exited but left a background process holding its output; further output is discarded\n", event)
		return nil
	}
	return err
}

// RunReload executes a once-per-run reload command. Unlike a per-deploy "after"
// hook it carries no per-certificate environment, so identical commands from
// different certificates can be coalesced into a single invocation. It receives
// only the names of the certificates that changed and triggered it, via
// GIBCERT_CHANGED_CERTS.
func RunReload(command string, changedCerts []string) error {
	if command == "" {
		return nil
	}
	cmd := shellCommand(command)
	cmd.Env = subenv.Hook(
		"GIBCERT_HOOK_API="+HookAPIVersion,
		"GIBCERT_EVENT=reload",
		"GIBCERT_CHANGED_CERTS="+strings.Join(changedCerts, ","),
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
