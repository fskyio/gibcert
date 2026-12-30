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

// Package deployapply implements atomic file staging, attribute enforcement,
// rollback, and hook execution for a single self-contained deploy Request.
//
// It intentionally depends only on the Go standard library and internal/subenv
// so standalone binaries such as gibcert-receive can link it without pulling
// in configuration parsers, storage, ACME, or cryptographic key generation.
package deployapply

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

// FileKind describes one supported deployable material kind.
type FileKind struct {
	Name        string
	DefaultMode fs.FileMode
	HookEnv     string
}

// FileKinds lists every kind of material a deploy target can install, in
// installation order.
var FileKinds = []FileKind{
	{"cert", 0o644, "GIBCERT_CERT_PATH"},
	{"chain", 0o644, "GIBCERT_CHAIN_PATH"},
	{"fullchain", 0o644, "GIBCERT_FULLCHAIN_PATH"},
	{"credential-list", 0o644, "GIBCERT_CREDENTIAL_LIST_PATH"},
	{"key", 0o600, "GIBCERT_KEY_PATH"},
	{"cert-der", 0o644, "GIBCERT_CERT_DER_PATH"},
	{"key-der", 0o600, "GIBCERT_KEY_DER_PATH"},
	{"ech-current", 0o600, "GIBCERT_ECH_CURRENT_PATH"},
	{"ech-previous", 0o600, "GIBCERT_ECH_PREVIOUS_PATH"},
	{"ech-config", 0o644, "GIBCERT_ECH_CONFIG_PATH"},
	{"ech-config-pem", 0o644, "GIBCERT_ECH_CONFIG_PEM_PATH"},
	{"ech-config-b64", 0o644, "GIBCERT_ECH_CONFIG_B64_PATH"},
	{"ech-json", 0o600, "GIBCERT_ECH_JSON_PATH"},
}

// ValidKind reports whether kind is a known deploy file kind.
func ValidKind(kind string) bool {
	for _, k := range FileKinds {
		if k.Name == kind {
			return true
		}
	}
	return false
}

// PrivateKind reports whether kind holds secret key material subject to strict
// permission checks.
func PrivateKind(kind string) bool {
	switch kind {
	case "key", "key-der", "ech-current", "ech-previous", "ech-json":
		return true
	}
	return false
}

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// File is one destination of a Request. A File with a Path but neither Data
// nor SHA256 is a configured destination for which there is no material; it is
// not written, but its path is still exported to hooks.
//
// Dry-run checks may populate SHA256 instead of Data so private key material
// never has to be sent over the wire during a check.
type File struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Data   []byte `json:"data,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Request is the complete, self-contained description of installing one deploy
// target's material on one machine. The same value is applied in-process for
// local deploys and sent to gibcert-receive for remote ones, so both paths
// share one staging, rollback, and hook implementation.
type Request struct {
	Cert   string       `json:"cert"`
	Target string       `json:"target"`
	Files  []File       `json:"files"`
	Owner  string       `json:"owner,omitempty"`
	Group  string       `json:"group,omitempty"`
	Mode   *fs.FileMode `json:"mode,omitempty"`
	Before string       `json:"before,omitempty"`
	After  string       `json:"after,omitempty"`
	// Unseen lists the kinds the sender has no record of this target having
	// received. They count as changed when deciding whether to run the after
	// hook, which is how a hook that failed on an earlier attempt is retried.
	Unseen []string `json:"unseen,omitempty"`
}

// FileByKind returns the destination of the given kind, or a zero File when
// the request has none.
func (r Request) FileByKind(kind string) File {
	for _, f := range r.Files {
		if f.Kind == kind {
			return f
		}
	}
	return File{}
}

// DigestOnly returns a shallow copy of r whose files replace raw Data with
// SHA256 digests so dry-run checks never transmit secret material.
func (r Request) DigestOnly() Request {
	out := r
	if len(r.Files) > 0 {
		out.Files = make([]File, len(r.Files))
		for i, f := range r.Files {
			if len(f.Data) > 0 {
				f.SHA256 = SHA256Hex(f.Data)
				f.Data = nil
			}
			out.Files[i] = f
		}
	}
	return out
}

// Validate checks the structural invariants every request must satisfy before
// it touches the filesystem. It is run for local requests and, because a
// request received from another machine is not trusted, again by the receiver.
func (r Request) Validate() error {
	if r.Before != "" && r.After == "" {
		return errors.New("before hook requires an after hook for recovery")
	}
	for _, s := range []string{r.Cert, r.Target, r.Owner, r.Group, r.Before, r.After} {
		if strings.ContainsRune(s, 0) {
			return errors.New("request fields must not contain NUL")
		}
	}
	seenKind := map[string]bool{}
	seenPath := map[string]string{}
	hasKey := false
	for _, f := range r.Files {
		if !ValidKind(f.Kind) {
			return fmt.Errorf("unknown file kind %q", f.Kind)
		}
		if seenKind[f.Kind] {
			return fmt.Errorf("duplicate file kind %q", f.Kind)
		}
		seenKind[f.Kind] = true
		// The same rule as config validation: a "/"-rooted path, which on
		// Windows names the current drive.
		if !strings.HasPrefix(f.Path, "/") || strings.ContainsRune(f.Path, 0) {
			return fmt.Errorf("%s: must be an absolute path, got %q", f.Kind, f.Path)
		}
		clean := filepath.Clean(f.Path)
		if other, ok := seenPath[clean]; ok {
			return fmt.Errorf("%s destination %q collides with %s", f.Kind, clean, other)
		}
		seenPath[clean] = f.Kind
		if f.SHA256 != "" {
			if len(f.Data) > 0 {
				return fmt.Errorf("%s: cannot specify both data and sha256", f.Kind)
			}
			if !isSHA256Hex(f.SHA256) {
				return fmt.Errorf("%s: invalid sha256 digest %q", f.Kind, f.SHA256)
			}
		}
		if PrivateKind(f.Kind) {
			hasKey = true
		}
	}
	if r.Mode != nil {
		if *r.Mode > 0o777 {
			return fmt.Errorf("mode %#o must be <= 0777", *r.Mode)
		}
		if hasKey && *r.Mode&0o117 != 0 {
			return fmt.Errorf("private-key mode must not permit other access or execution, got %#o", *r.Mode)
		}
	}
	for _, k := range r.Unseen {
		if !ValidKind(k) {
			return fmt.Errorf("unknown unseen kind %q", k)
		}
	}
	return nil
}
