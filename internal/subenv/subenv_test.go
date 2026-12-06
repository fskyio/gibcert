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

package subenv

import (
	"slices"
	"strings"
	"testing"
)

func envMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestAllowlistsBlockSecretsAndCredentialsDir(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/gibcert.service")
	t.Setenv("CF_API_TOKEN", "super-secret-token")
	t.Setenv("GIBCERT_EAB_HMAC", "hmac-secret")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")
	t.Setenv("PATH", "/usr/bin:/bin")

	for name, env := range map[string][]string{
		"Minimal":  Minimal(),
		"DNS":      DNS(),
		"NSUpdate": NSUpdate(),
		"SSH":      SSH(),
		"Hook":     Hook("GIBCERT_EVENT=after-deploy"),
	} {
		if env == nil {
			t.Fatalf("%s returned nil slice", name)
		}
		m := envMap(env)
		for _, forbidden := range []string{"CREDENTIALS_DIRECTORY", "CF_API_TOKEN", "GIBCERT_EAB_HMAC"} {
			if _, ok := m[forbidden]; ok {
				t.Errorf("%s leaked %s", name, forbidden)
			}
		}
		if m["PATH"] != "/usr/bin:/bin" {
			t.Errorf("%s PATH = %q, want /usr/bin:/bin", name, m["PATH"])
		}
	}

	if got := envMap(SSH())["SSH_AUTH_SOCK"]; got != "/tmp/agent.sock" {
		t.Errorf("SSH() SSH_AUTH_SOCK = %q, want /tmp/agent.sock", got)
	}
	if _, ok := envMap(Minimal())["SSH_AUTH_SOCK"]; ok {
		t.Error("Minimal() must not inherit SSH_AUTH_SOCK")
	}
	if _, ok := envMap(DNS())["SSH_AUTH_SOCK"]; ok {
		t.Error("DNS() must not inherit SSH_AUTH_SOCK")
	}
	if got := envMap(Hook("GIBCERT_EVENT=after-deploy"))["GIBCERT_EVENT"]; got != "after-deploy" {
		t.Errorf("Hook() GIBCERT_EVENT = %q, want after-deploy", got)
	}
}

func TestSecretCommandStripsCredentialsAndGibcertVars(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/gibcert.service")
	t.Setenv("GIBCERT_STATE_DIR", "/var/lib/gibcert")
	t.Setenv("VAULT_ADDR", "https://vault.internal")

	env := SecretCommand()
	if env == nil {
		t.Fatal("SecretCommand returned nil slice")
	}
	m := envMap(env)
	if _, ok := m["CREDENTIALS_DIRECTORY"]; ok {
		t.Error("SecretCommand leaked CREDENTIALS_DIRECTORY")
	}
	if _, ok := m["GIBCERT_STATE_DIR"]; ok {
		t.Error("SecretCommand leaked GIBCERT_STATE_DIR")
	}
	if m["VAULT_ADDR"] != "https://vault.internal" {
		t.Errorf("SecretCommand dropped VAULT_ADDR: got %q", m["VAULT_ADDR"])
	}
}

func TestAllowReturnsNonNilEmptySlice(t *testing.T) {
	got := allow([]string{"GIBCERT_DEFINITELY_UNSET_VAR_12345"})
	if got == nil || !slices.Equal(got, []string{}) {
		t.Fatalf("allow() = %#v, want non-nil empty slice", got)
	}
}
