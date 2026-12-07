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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitfield.org/fsky/gibcert/internal/onion"
	"gitfield.org/fsky/gibcert/internal/paths"
)

func TestOnionCLICheckShowAndCAShow(t *testing.T) {
	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum512(seed[:])
	h[0] &= 248
	h[31] &= 63
	h[31] |= 64
	key, err := onion.NewKeyFromExpanded(h[:])
	if err != nil {
		t.Fatal(err)
	}

	hsDir := t.TempDir()
	header := []byte("== ed25519v1-secret: type0 ==\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(hsDir, "hs_ed25519_secret_key"), append(header, h[:]...), 0o600); err != nil {
		t.Fatal(err)
	}

	var dirSrv *httptest.Server
	dirSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   dirSrv.URL + "/nonce",
			"newAccount": dirSrv.URL + "/acct",
			"newOrder":   dirSrv.URL + "/order",
			"revokeCert": dirSrv.URL + "/revoke",
			"keyChange":  dirSrv.URL + "/key",
			"meta": map[string]any{
				"inBandOnionCAARequired": true,
			},
		})
	}))
	defer dirSrv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "gibcert.scfg")
	cfgText := `
ca onion-ca {
	type acme
	directory ` + dirSrv.URL + `/directory
}

account onion-acct {
	ca onion-ca
	proxy socks5h://user:supersecret@127.0.0.1:9050
}

certificate my-onion {
	account onion-acct
	names ` + key.Address() + ` *.` + key.Address() + `
	challenge onion-csr-01
	onion {
		hs-dir ` + hsDir + `
		caa 128 issue "ca.example;validationmethods=onion-csr-01"
	}
}
`
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &paths.Paths{Config: cfgPath, State: filepath.Join(tmp, "state")}

	out, errOut, code := captureCommand(t, func() int { return cmdCheck(p, nil) })
	if code != 0 || !strings.Contains(out, "ok:") {
		t.Fatalf("cmdCheck code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "Certificate Transparency") {
		t.Fatalf("cmdCheck stderr = %q, want CT advisory warning", errOut)
	}

	out, errOut, code = captureCommand(t, func() int { return cmdShow(p, []string{"my-onion"}) })
	if code != 0 {
		t.Fatalf("cmdShow code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if strings.Contains(out, "supersecret") {
		t.Fatalf("cmdShow leaked proxy password in stdout:\n%s", out)
	}
	for _, want := range []string{
		"proxy:       socks5h://user:xxxxx@127.0.0.1:9050",
		"challenge:   onion-csr-01",
		"onion dir:   " + hsDir,
		"onion caa:   1 record(s)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("cmdShow output missing %q;\ngot:\n%s", want, out)
		}
	}

	out, errOut, code = captureCommand(t, func() int { return cmdCA(p, []string{"show", "onion-ca"}) })
	if code != 0 {
		t.Fatalf("cmdCA show code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(out, "onion caa:   in-band required") {
		t.Fatalf("cmdCA show missing in-band onion CAA indicator;\ngot:\n%s", out)
	}
}
