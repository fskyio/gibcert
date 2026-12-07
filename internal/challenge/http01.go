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

package challenge

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type HTTP01Webroot struct {
	Webroot string
}

func (h *HTTP01Webroot) Present(token, keyAuth string) (cleanup func(), err error) {
	if err := validateHTTP01Token(token); err != nil {
		return nil, err
	}
	dir := filepath.Join(h.Webroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	path := filepath.Join(dir, token)
	if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to write challenge token through symlink %s", path)
	}
	tmp, err := os.CreateTemp(dir, ".gibcert-http01-*")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(keyAuth); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("install %s: %w", path, err)
	}
	return func() { _ = os.Remove(path) }, nil
}

// validateHTTP01Token enforces RFC 8555 section 8.1: tokens must be non-empty
// base64url strings so a malicious CA cannot traverse out of the challenge dir.
func validateHTTP01Token(token string) error {
	if token == "" {
		return fmt.Errorf("http-01 token is empty")
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return fmt.Errorf("http-01 token %q contains invalid character %q", token, c)
		}
	}
	return nil
}

// HTTP01Standalone serves http-01 challenge responses from a built-in HTTP
// listener. It is reused across all authorizations in a single issuance: call
// Start once before the authz loop, Present per token, and Shutdown at the end.
type HTTP01Standalone struct {
	Listen string

	mu     sync.Mutex
	tokens map[string]string
	srv    *http.Server
	addr   string
}

// Addr returns the bound listener address after Start succeeds.
func (h *HTTP01Standalone) Addr() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.addr
}

func (h *HTTP01Standalone) Start() error {
	addr := h.Listen
	if addr == "" {
		addr = ":80"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	h.mu.Lock()
	h.addr = ln.Addr().String()
	h.tokens = map[string]string{}
	h.mu.Unlock()
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/acme-challenge/", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		h.mu.Lock()
		keyAuth, ok := h.tokens[token]
		h.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(keyAuth))
	})
	h.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() { _ = h.srv.Serve(ln) }()
	return nil
}

func (h *HTTP01Standalone) Present(token, keyAuth string) (cleanup func(), err error) {
	if h.srv == nil {
		return nil, fmt.Errorf("HTTP01Standalone.Start was not called")
	}
	h.mu.Lock()
	h.tokens[token] = keyAuth
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		delete(h.tokens, token)
		h.mu.Unlock()
	}, nil
}

func (h *HTTP01Standalone) Shutdown(ctx context.Context) error {
	if h.srv == nil {
		return nil
	}
	return h.srv.Shutdown(ctx)
}
