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

package config

import (
	"slices"
	"strings"
	"testing"
)

func TestProviderRoutesFor(t *testing.T) {
	routes := ProviderRoutes{
		{Provider: "zone", Domains: []string{"example.com", "Example.NET."}},
		{Provider: "default"},
		{Provider: "subzone", Domains: []string{"lab.example.com"}},
	}
	reversed := slices.Clone(routes)
	slices.Reverse(reversed)
	for name, want := range map[string]string{
		"example.com":                     "zone",
		"www.example.com":                 "zone",
		"*.example.com":                   "zone",
		"WWW.EXAMPLE.net":                 "zone",
		"example.net.":                    "zone",
		"lab.example.com":                 "subzone",
		"*.lab.example.com":               "subzone",
		"_443._tcp.host.lab.example.com.": "subzone",
		"notlab.example.com":              "zone",
		"notexample.com":                  "default",
		"com":                             "default",
	} {
		if got := routes.For(name); got != want {
			t.Errorf("For(%q) = %q, want %q", name, got, want)
		}
		if got := reversed.For(name); got != want {
			t.Errorf("reversed For(%q) = %q, want %q", name, got, want)
		}
	}
	if got := routes[:1].For("example.org"); got != "" {
		t.Errorf("uncovered name got provider %q, want none", got)
	}
}

func TestProviderRoutesConfig(t *testing.T) {
	const preamble = `
account letsencrypt {
}
provider one {
  type dns
  driver powerdns
}
provider two {
  type dns
  driver powerdns
}
provider hand {
  type dns
  driver manual
}
`
	cert := func(names, blocks string) string {
		return "certificate c {\n  account letsencrypt\n  names " + names + "\n" + blocks + "\n}\n"
	}
	challenge := func(body string) string { return "  challenge dns-01 {\n" + body + "\n  }" }
	for _, tc := range []struct {
		name string
		src  string
		want string // empty means the config is valid
	}{
		{name: "single provider", src: cert("example.com example.net", challenge("provider one"))},
		{name: "default and domains", src: cert("example.com *.example.net", challenge("provider one\nprovider two example.net"))},
		{name: "domains only", src: cert("example.com www.example.net", challenge("provider one example.com\nprovider two example.net"))},
		{name: "same provider on two lines", src: cert("example.com example.net", challenge("provider one example.com\nprovider one example.net"))},
		{
			name: "group table with routes the certificate does not use",
			src: "group dns {\n" + challenge("provider one example.com example.org\nprovider two example.net") + "\n}\n" +
				cert("www.example.com", "  groups dns"),
		},
		{name: "alias with one provider", src: cert("example.com example.net", challenge("provider one example.com\nprovider one example.net\nalias-domain alias.example"))},
		{name: "tlsa names routed", src: cert("example.com", challenge("provider one")+"\n  tlsa {\nport 25\nnames mx.example.com mx.example.net\nprovider one example.com\nprovider two example.net\n  }")},
		{name: "dns-persist-01 with an uncovered name", src: cert("example.com example.net", "  challenge dns-persist-01 {\nprovider one example.com\n  }")},

		{name: "name without provider", src: cert("example.com notexample.com", challenge("provider one example.com")), want: `no provider covers "notexample.com"`},
		{name: "two defaults", src: cert("example.com", challenge("provider one\nprovider two")), want: "only one provider may be listed without domains"},
		{name: "repeated domain", src: cert("example.com", challenge("provider one example.com\nprovider two Example.com.")), want: "listed more than once"},
		{name: "unknown provider on an unused route", src: cert("example.com", challenge("provider one\nprovider nope example.net")), want: `unknown provider "nope"`},
		{name: "wildcard domain", src: cert("example.com", challenge("provider one *.example.com")), want: "not a valid domain"},
		{name: "leading dot", src: cert("example.com", challenge("provider one\nprovider two .example.com")), want: "not a valid domain"},
		{name: "address as domain", src: cert("example.com", challenge("provider one\nprovider two 192.0.2.1")), want: "not a valid domain"},
		{name: "alias with two providers", src: cert("example.com example.net", challenge("provider one\nprovider two example.net\nalias-domain alias.example")), want: "cannot be combined with more than one provider"},
		{name: "no provider name", src: cert("example.com", challenge("provider")), want: "want a provider name"},
		{name: "provider block", src: cert("example.com", challenge("provider one example.com {\nalias-domain alias.example\n}")), want: "does not take a block"},
		{name: "tlsa name without provider", src: cert("example.com example.net", challenge("provider one")+"\n  tlsa {\nport 443\nprovider one example.com\n  }"), want: "no provider covers _443._tcp.example.net."},
		{name: "tlsa route to a driver without edits", src: cert("example.com", challenge("provider one")+"\n  tlsa {\nport 443\nprovider one\nprovider hand example.net\n  }"), want: "does not support persistent record edits"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Read(strings.NewReader(preamble + tc.src))
			if err == nil {
				err = cfg.Validate()
			}
			if tc.want == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got error %v, want substring %q", err, tc.want)
			}
		})
	}
}
