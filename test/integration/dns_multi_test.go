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

//go:build integration

package integration

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"gitfield.org/fsky/gibcert/internal/storage"
)

func TestMultipleDNSProvidersKnotAndPowerDNS(t *testing.T) {
	pdns := startPowerDNS(t, pdnsZoneSpec{Name: "example.net"})
	// Pebble resolves through Knot, which proxies example.net to PowerDNS.
	knot := startKnotForwarding(t, pdns.DNSPort, zoneSpec{Name: "example.test."})
	pebble := startPebble(t, pebbleOptions{DNSServer: knot.Addr})

	work := t.TempDir()
	fullchain := filepath.Join(work, "fullchain.pem")
	apiKey := writeFile(t, filepath.Join(work, "pdns-api-key"), pdns.APIKey+"\n")
	cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), fmt.Sprintf(`
ca pebble {
	directory %q
}

account pebble {
	ca pebble
	email ops@example.test
}

provider knot {
	type dns
	driver rfc2136
	command %q
	server %s
	zone example.test
	secret tsig-key {
		file %q
	}
}

provider pdns {
	type dns
	driver powerdns
	api-url %q
	secret api-key {
		file %q
	}
}

certificate multi {
	account pebble
	names example.test *.example.test example.net www.example.net

	challenge dns-01 {
		provider knot
		provider pdns example.net
		propagation-timeout 0s
	}

	tlsa {
		provider knot
		provider pdns example.net
		names example.test example.net www.example.net
		port 443
		ttl 60
	}

	deploy local {
		fullchain %q
		key %q
		mode 0600
	}
}
`,
		pebble.DirectoryURL,
		requireBin(t, "nsupdate"), knot.ServerField, knot.BINDKeyFile,
		pdns.APIURL, apiKey,
		fullchain, filepath.Join(work, "key.pem"),
	))

	mustGibcert(t, pebble.Env(), "--config", cfgPath, "--state-dir", filepath.Join(work, "state"), "apply", "--yes")
	verifyFullchainPEM(t, fullchain, []string{"example.test", "*.example.test", "example.net", "www.example.net"}, pebble.RootCertPool(t))

	// Query each authoritative server directly: records must be on the
	// provider responsible for the name, and challenges must be gone.
	for _, zone := range []struct {
		host  string
		port  int
		names []string
	}{
		{knot.Host, knot.Port, []string{"example.test"}},
		{pdns.Host, pdns.DNSPort, []string{"example.net", "www.example.net"}},
	} {
		for _, name := range zone.names {
			tlsa, err := digShort(t, zone.host, zone.port, "_443._tcp."+name, "TLSA")
			if err != nil {
				t.Fatal(err)
			}
			if len(tlsa) != 2 {
				t.Fatalf("TLSA for %s on port %d = %v, want current and next", name, zone.port, tlsa)
			}
			txt, err := digShort(t, zone.host, zone.port, "_acme-challenge."+name, "TXT")
			if err != nil {
				t.Fatal(err)
			}
			if len(txt) != 0 {
				t.Fatalf("challenge TXT for %s not cleaned up: %v", name, txt)
			}
		}
	}
}

// Publication only: gibcert verifies standing records through the system
// resolver, so end-to-end dns-persist-01 issuance needs a real domain.
func TestDNSPersistInstallOnRealDNSServers(t *testing.T) {
	for _, driver := range []string{"nsupdate", "knsupdate", "powerdns"} {
		t.Run(driver, func(t *testing.T) {
			work := t.TempDir()
			var provider, dnsHost string
			var dnsPort int
			var resolver string
			if driver == "powerdns" {
				pdns := startPowerDNS(t)
				dnsHost, dnsPort, resolver = pdns.Host, pdns.DNSPort, pdns.DNSAddr
				provider = fmt.Sprintf("driver powerdns\n\tapi-url %q\n\tsecret api-key {\n\t\tfile %q\n\t}",
					pdns.APIURL, writeFile(t, filepath.Join(work, "pdns-api-key"), pdns.APIKey+"\n"))
			} else {
				knot := startKnot(t)
				dnsHost, dnsPort, resolver = knot.Host, knot.Port, knot.Addr
				keyFile := knot.BINDKeyFile
				if driver == "knsupdate" {
					keyFile = knot.KnotKeyFile
				}
				provider = fmt.Sprintf("driver rfc2136\n\tcommand %q\n\tserver %s\n\tzone example.test\n\tsecret tsig-key {\n\t\tfile %q\n\t}",
					requireBin(t, driver), knot.ServerField, keyFile)
			}
			pebble := startPebble(t, pebbleOptions{DNSServer: resolver})

			stateDir := filepath.Join(work, "state")
			cfgPath := writeFile(t, filepath.Join(work, "gibcert.scfg"), fmt.Sprintf(`
ca pebble {
	directory %q
	persist-identifier ca.example.test
}

account pebble {
	ca pebble
	email ops@example.test
}

provider dns {
	type dns
	%s
}

certificate persisted {
	account pebble
	names persist.example.test *.persist.example.test

	challenge dns-persist-01 {
		provider dns
	}
}
`, pebble.DirectoryURL, provider))
			args := []string{"--config", cfgPath, "--state-dir", stateDir}

			// Registers the account; issuance fails because no record exists yet.
			if out, err := runGibcert(t, pebble.Env(), append(args, "apply", "--yes")...); err == nil {
				t.Fatalf("apply succeeded without a standing record:\n%s", out)
			}
			account, err := storage.New(stateDir).LoadAccountMeta("pebble")
			if err != nil || account.URL == "" {
				t.Fatalf("account not registered: %+v, err=%v", account, err)
			}

			// Installing twice must not duplicate the record.
			mustGibcert(t, pebble.Env(), append(args, "dns-persist", "install", "persisted")...)
			mustGibcert(t, pebble.Env(), append(args, "dns-persist", "install", "persisted")...)

			txt, err := digShort(t, dnsHost, dnsPort, "_validation-persist.persist.example.test", "TXT")
			if err != nil {
				t.Fatal(err)
			}
			want := []string{fmt.Sprintf(`"ca.example.test; accounturi=%s; policy=wildcard"`, account.URL)}
			if !slices.Equal(txt, want) {
				t.Fatalf("standing record = %q, want %q", txt, want)
			}
		})
	}
}
