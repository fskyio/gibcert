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
	"strings"
	"testing"
	"time"
)

func TestParseAndValidateECHValid(t *testing.T) {
	input := `
provider cloudflare {
	type dns
	driver exec
	command /usr/libexec/gibdns/gibdns-cloudflare
}

host web1 {
	address web1.example.net
}

ech edge {
	public-name Public.Example.COM.
	max-name-length 128

	key {
		kem p256
		cipher-suite hkdf-sha256 aes-128-gcm
		cipher-suite hkdf-sha256 chacha20-poly1305
	}

	rotate {
		every 12h
		grace-period 2h
	}

	dns alias-target {
		provider cloudflare
		mode replace
		ttl 300
		priority 1
		target .
		alpn h2 h3
		ipv4hint 192.0.2.1
		ipv6hint 2001:db8::1
		names ech.example.com
	}

	dns patched {
		provider cloudflare
		mode patch
		names site.example.com
	}

	dns dot {
		provider cloudflare
		mode replace
		type svcb
		scheme dns
		port 853
		ttl 600
		alpn dot
		names dns.example.com
	}

	deploy nginx {
		host web1
		current /etc/nginx/ech/current.ech
		previous /etc/nginx/ech/previous.ech
		group ssl-cert
		mode 0640
		after "sudo -n systemctl reload nginx"
	}

	reload "systemctl reload nginx"
}
`
	cfg, err := Read(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(cfg.ECHs) != 1 {
		t.Fatalf("ECHs len = %d, want 1", len(cfg.ECHs))
	}
	e := cfg.ECHs[0]
	if e.PublicName != "public.example.com" || e.MaxNameLength != 128 || e.Key.KEM != "p256" {
		t.Fatalf("unexpected ech header: %+v", e)
	}
	if e.Rotate.Every != 12*time.Hour || e.Rotate.GracePeriod != 2*time.Hour {
		t.Fatalf("unexpected rotate: %+v", e.Rotate)
	}
	if owners := e.DNS[0].Owners(); len(owners) != 1 || owners[0] != "ech.example.com." {
		t.Fatalf("alias-target owners = %v", owners)
	}
	if owners := e.DNS[2].Owners(); len(owners) != 1 || owners[0] != "_853._dns.dns.example.com." {
		t.Fatalf("dot owners = %v", owners)
	}
}

func TestValidateECHErrors(t *testing.T) {
	base := `
provider pdns {
	type dns
	driver powerdns
	api-url https://ns.example.com
	secret api-key {
		value x
	}
}
provider rfc {
	type dns
	driver rfc2136
	server 192.0.2.53
}
`
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{
			name: "missing public-name",
			cfg: base + `
ech a {
}`,
			want: "public-name is required",
		},
		{
			name: "ttl exceeds grace-period",
			cfg: base + `
ech a {
	public-name pub.example.com
	rotate {
		every 1h
		grace-period 5m
	}
	dns web {
		provider pdns
		ttl 300
		names example.com
	}
}`,
			want: "must be less than rotate.grace-period",
		},
		{
			name: "patch mode rejects nsupdate",
			cfg: base + `
ech a {
	public-name pub.example.com
	dns web {
		provider rfc
		mode patch
		names example.com
	}
}`,
			want: "mode patch requires a provider supporting RRset reads",
		},
		{
			name: "patch mode rejects replace-only alpn",
			cfg: base + `
ech a {
	public-name pub.example.com
	dns web {
		provider pdns
		mode patch
		alpn h2
		names example.com
	}
}`,
			want: "alpn is only valid in mode replace",
		},
		{
			name: "mlkem768-x25519 rejects PEM deploy",
			cfg: base + `
ech a {
	public-name pub.example.com
	key {
		kem mlkem768-x25519
	}
	deploy nginx {
		current /etc/nginx/ech/current.ech
	}
}`,
			want: "cannot be deployed as RFC 9934 PEM",
		},
		{
			name: "mlkem1024-p384 rejects PEM deploy",
			cfg: base + `
ech a {
	public-name pub.example.com
	key {
		kem mlkem1024-p384
	}
	deploy nginx {
		current /etc/nginx/ech/current.ech
	}
}`,
			want: "cannot be deployed as RFC 9934 PEM",
		},
		{
			name: "mlkem768 rejects PEM deploy",
			cfg: base + `
ech a {
	public-name pub.example.com
	key {
		kem mlkem768
	}
	deploy nginx {
		previous /etc/nginx/ech/previous.ech
	}
}`,
			want: "cannot be deployed as RFC 9934 PEM",
		},
		{
			name: "private deploy rejects world-readable mode",
			cfg: base + `
ech a {
	public-name pub.example.com
	deploy nginx {
		current /etc/nginx/ech/current.ech
		mode 0644
	}
}`,
			want: "private-key mode must not permit other access or execution",
		},
		{
			name: "deploy path collision with certificate",
			cfg: base + `
ca local {
	type local
}
certificate c {
	ca local
	names example.com
	deploy app {
		fullchain /etc/tls/shared.pem
	}
}
ech a {
	public-name pub.example.com
	deploy app {
		config-pem /etc/tls/shared.pem
	}
}`,
			want: "collides with certificate",
		},
		{
			name: "duplicate DNS owner across ech blocks",
			cfg: base + `
ech a {
	public-name pub1.example.com
	dns web {
		provider pdns
		names example.com
	}
}
ech b {
	public-name pub2.example.com
	dns web {
		provider pdns
		names example.com
	}
}`,
			want: "collides with ech",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Read(strings.NewReader(tc.cfg))
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			err = cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %v, want %q", err, tc.want)
			}
		})
	}
}
