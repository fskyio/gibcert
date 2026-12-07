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

package receive

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gitfield.org/fsky/gibcert/internal/deployapply"
)

// Policy constrains what requests a gibcert-receive instance will accept.
// When left zero-valued, any structurally valid request that the login user
// has OS permission to apply is accepted.
type Policy struct {
	// AllowDirs, when non-empty, requires every file destination in a request
	// to resolve strictly inside one of these directories.
	AllowDirs []string
	// NoHooks refuses any request that carries a before or after hook.
	NoHooks bool
	// AllowHooks, when non-empty, requires every non-empty before and after
	// hook in a request to match one of these commands verbatim.
	AllowHooks []string
}

// Validate checks that p itself is well-formed before serving requests.
func (p Policy) Validate() error {
	if p.NoHooks && len(p.AllowHooks) > 0 {
		return errors.New("--no-hooks and --allow-hook cannot be combined")
	}
	for _, dir := range p.AllowDirs {
		if !strings.HasPrefix(dir, "/") || strings.ContainsRune(dir, 0) {
			return fmt.Errorf("--allow-dir %q must be an absolute path", dir)
		}
	}
	for _, hook := range p.AllowHooks {
		if hook == "" {
			return errors.New("--allow-hook must not be empty")
		}
		if strings.ContainsRune(hook, 0) {
			return errors.New("--allow-hook must not contain NUL")
		}
	}
	return nil
}

// Check enforces p against req. It returns a non-nil error if any destination
// path or hook violates the receiver policy.
func (p Policy) Check(req deployapply.Request) error {
	if p.NoHooks {
		if req.Before != "" || req.After != "" {
			return errors.New("hooks are disabled by receiver policy")
		}
	} else if len(p.AllowHooks) > 0 {
		if req.Before != "" && !slices.Contains(p.AllowHooks, req.Before) {
			return fmt.Errorf("before hook %q is not allowed by receiver policy", req.Before)
		}
		if req.After != "" && !slices.Contains(p.AllowHooks, req.After) {
			return fmt.Errorf("after hook %q is not allowed by receiver policy", req.After)
		}
	}
	if len(p.AllowDirs) == 0 {
		return nil
	}
	allowed := make([]string, 0, len(p.AllowDirs))
	for _, dir := range p.AllowDirs {
		resolved, err := resolveNearest(dir)
		if err != nil {
			return fmt.Errorf("resolve allowed directory %q: %w", dir, err)
		}
		allowed = append(allowed, resolved)
	}
	for _, f := range req.Files {
		if err := checkAllowedPath(f.Path, allowed); err != nil {
			return fmt.Errorf("%s: %w", f.Kind, err)
		}
	}
	return nil
}

func checkAllowedPath(dst string, allowedRoots []string) error {
	for _, seg := range strings.FieldsFunc(dst, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("destination %s must not contain '..' segments", dst)
		}
	}
	clean := filepath.Clean(dst)
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("destination %s is a symbolic link", dst)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parentReal, err := resolveNearest(filepath.Dir(clean))
	if err != nil {
		return err
	}
	dstReal := filepath.Join(parentReal, filepath.Base(clean))
	for _, root := range allowedRoots {
		if withinDir(root, dstReal) {
			return nil
		}
	}
	return fmt.Errorf("destination %s is outside allowed directories", dst)
}

func withinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveNearest resolves symlinks for the nearest existing ancestor of path
// and rejoins any non-existent trailing path components.
func resolveNearest(path string) (string, error) {
	cur := filepath.Clean(path)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
