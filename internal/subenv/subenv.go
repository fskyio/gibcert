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

// Package subenv builds scrubbed environments for child processes so secrets
// held in gibcert's environment (such as env-sourced tokens or systemd's
// CREDENTIALS_DIRECTORY) do not leak into hooks, DNS helpers, ssh, or
// standalone challenge listeners.
//
// Every builder returns a non-nil slice, because exec.Cmd treats a nil Env as
// "inherit the entire parent environment".
package subenv

import (
	"os"
	"strings"
)

var (
	minimalNames = []string{
		"PATH", "TMPDIR", "TMP", "TEMP", "TZ",
		"SYSTEMROOT", "WINDIR",
		"path",
	}

	dnsNames = []string{
		"PATH", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
		"HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy",
		"home", "user", "path",
	}

	nsupdateNames = []string{
		"PATH", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
		"HOME", "KRB5CCNAME", "RES_OPTIONS",
		"USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
		"home", "user", "path",
	}

	sshNames = []string{
		"PATH", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
		"HOME", "USER", "LOGNAME", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR", "KRB5CCNAME",
		"USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
		"APPDATA", "LOCALAPPDATA",
		"home", "user", "path",
	}

	hookNames = []string{
		"PATH", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM",
		"HOME", "USER", "LOGNAME", "SHELL",
		"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy",
		"USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
		"APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
		"home", "user", "path",
	}
)

// Minimal returns the narrowest environment for isolated internal helpers such
// as standalone challenge listeners.
func Minimal() []string {
	return allow(minimalNames)
}

// DNS returns the scrubbed environment passed to external gibdns providers.
func DNS() []string {
	return allow(dnsNames)
}

// NSUpdate returns the scrubbed environment passed to RFC 2136 nsupdate.
func NSUpdate() []string {
	return allow(nsupdateNames)
}

// SSH returns the scrubbed environment passed to the system ssh client for
// remote deployments.
func SSH() []string {
	return allow(sshNames)
}

// Hook returns the scrubbed environment passed to deploy before/after/reload
// hooks, with any extra "KEY=VALUE" entries appended.
func Hook(extra ...string) []string {
	env := allow(hookNames)
	return append(env, extra...)
}

// SecretCommand returns the parent environment minus gibcert internals and
// systemd's CREDENTIALS_DIRECTORY. External secret helpers (pass, vault, gpg,
// op, aws, etc.) may rely on their own tool-specific environment variables, so
// a denylist is used instead of a narrow allowlist.
func SecretCommand() []string {
	parent := os.Environ()
	env := make([]string, 0, len(parent))
	for _, kv := range parent {
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "CREDENTIALS_DIRECTORY") || strings.HasPrefix(strings.ToUpper(k), "GIBCERT_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func allow(names []string) []string {
	env := make([]string, 0, len(names))
	for _, name := range names {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}
