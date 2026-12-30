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
	"fmt"
	"io/fs"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/onion"
)

type Config struct {
	CAs             []*CA
	Accounts        []*Account
	Providers       []*Provider
	Groups          []*Group
	Certificates    []*Certificate
	ECHs            []*ECH
	Hosts           []*Host
	GlobalChallenge *GlobalChallenge
}

// Group is a named bundle of inheritable certificate settings. A certificate
// that lists the group (via "groups") inherits any field the group sets and may
// override it. Resolution order is: group defaults are applied first, then the
// certificate's own settings override them, and finally "{cert}"/"{name}" path
// templates in deploy targets are expanded. A group cannot set "names" and
// cannot reference other groups. See applyGroups for the merge rules:
//
//   - Scalar settings (issuer, profile, preferred-chain, valid-for, key,
//     challenge, renew): a certificate value, if set, fully replaces the group
//     value; if the certificate leaves it unset, the value is inherited. It is
//     an error for two groups to set the same scalar.
//   - Deploys: merged by name, field by field. A certificate deploy with the
//     same name as an inherited one overrides only the fields it sets; a deploy
//     with a new name is added alongside the inherited ones.
//     Within a deploy, hosts are not merged: a deploy that sets "host"
//     replaces the inherited host list as a whole.
type Group struct {
	Name           string
	Account        string
	CA             string
	Profile        string
	PreferredChain string
	ValidFor       time.Duration
	Key            KeySpec
	Challenge      ChallengeSpec
	Onion          *OnionSpec
	Renew          RenewSpec
	Deploys        []*Deploy
	Reloads        []string
}

type CA struct {
	Name              string
	Type              string
	Directory         string
	Proxy             string
	CommonName        string
	Key               KeySpec
	ValidFor          time.Duration
	PersistIdentifier string
	// Profile is the default ACME certificate profile requested for
	// certificates issued by this CA. Individual certificates may override
	// it. Empty means no profile is requested.
	Profile string
	// Discontinued says since when a built-in CA no longer issues certificates.
	// Its profile is only kept so that existing configs load and stored state
	// can be read. It is empty for every other CA.
	Discontinued string
}

type Account struct {
	Name string
	CA   string
	// Directory and Proxy are resolved from CA during validation when unset.
	Directory string
	Proxy     string
	Email     string
	EAB       *EABSpec
}

type EABSpec struct {
	KID     string
	HMACKey SecretValue
}

type Provider struct {
	Name               string
	Type               string
	Driver             string
	HandlesPropagation bool
	Fields             map[string][]string
	Secrets            []*Secret
}

type Secret struct {
	Name              string
	File              string
	Value             string
	Env               string
	Command           []string
	SystemdCredential string
}

type SecretValue struct {
	File              string
	Value             string
	Env               string
	Command           []string
	SystemdCredential string
}

type Certificate struct {
	Name    string
	Account string
	CA      string
	// Groups lists the groups whose settings this certificate inherits, in
	// precedence order. It is cleared once applyGroups has merged them in.
	Groups         []string
	Names          []string
	ValidFor       time.Duration
	PreferredChain string
	// Profile is the ACME certificate profile requested for this
	// certificate. It overrides any profile set on the CA. Empty means the
	// CA's profile (if any) is used.
	Profile   string
	Key       KeySpec
	Challenge ChallengeSpec
	Onion     *OnionSpec
	Renew     RenewSpec
	Deploys   []*Deploy
	// Reloads are commands run once per reconcile run (not per deploy) when any
	// deploy on this certificate changed. Unlike a deploy "after" hook they
	// carry no per-certificate environment, so identical commands across
	// certificates are coalesced into a single invocation. Inheritable via
	// groups.
	Reloads []string
	TLSA    *TLSASpec
	// Failover lists alternate ACME issuers, in priority order, tried when the
	// primary issuer (account or ca above) cannot issue. Each entry resolves
	// like a certificate's primary issuer: an explicit account, or a ca whose
	// implicit "ca:<name>" account is used. Only valid for ACME certificates.
	Failover []Issuer
	// Requires and Wants name other certificates this one depends on, modelled
	// on systemd's Requires=/Wants=. Both make the named certificates run first
	// (within "apply" and "renew"). Requires additionally gates: if a required
	// certificate fails or is itself skipped during the run, this certificate is
	// skipped (not issued or deployed). Wants is advisory ordering only.
	Requires []string
	Wants    []string
}

// Issuer names an ACME issuer by either an explicit account or a ca (whose
// implicit "ca:<name>" account is used). Exactly one field is set.
type Issuer struct {
	Account string
	CA      string
}

type TLSASpec struct {
	Providers    ProviderRoutes
	Ports        []TLSAPort
	Names        []string // base (sub)domains for TLSA owners; empty = certificate names
	TTL          int
	Usage        int
	Selector     int
	MatchingType int
}

type TLSAPort struct {
	Port     int
	Protocol string
}

// TLSAOwners returns the owner names, with trailing dots, under which TLSA
// records are published for c: one per (port, name) pair over the tlsa names,
// or over the certificate's DNS names when none are configured (IP address
// names cannot own TLSA records and are skipped). Wildcard prefixes are
// stripped, names are lowercased, and duplicates are dropped, so equal owners
// compare equal as strings. It returns nil when c has no tlsa block.
func (c *Certificate) TLSAOwners() []string {
	if c.TLSA == nil {
		return nil
	}
	names := c.TLSA.Names
	if len(names) == 0 {
		names = c.Names
	}
	seen := map[string]bool{}
	var owners []string
	for _, name := range names {
		if IsIPName(name) || IsOnionName(name) {
			continue
		}
		base := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(name, "*."), "."))
		for _, p := range c.TLSA.Ports {
			owner := fmt.Sprintf("_%d._%s.%s.", p.Port, strings.ToLower(p.Protocol), base)
			if seen[owner] {
				continue
			}
			seen[owner] = true
			owners = append(owners, owner)
		}
	}
	return owners
}

type KeySpec struct {
	Type  string
	Curve string
	Bits  int
	Reuse bool
}

type ChallengeSpec struct {
	Type               string
	Webroot            string
	Listen             string
	Providers          ProviderRoutes
	PropagationTimeout *time.Duration
	AliasFQDN          string
	AliasDomain        string
}

// ProviderRoute assigns a DNS provider to the names at or below its domains.
// Without domains it is the default for names no other route covers.
type ProviderRoute struct {
	Provider string
	Domains  []string
}

func (r ProviderRoute) String() string {
	if len(r.Domains) == 0 {
		return r.Provider
	}
	return r.Provider + " (" + strings.Join(r.Domains, ", ") + ")"
}

// ProviderRoutes selects the DNS provider responsible for a name.
type ProviderRoutes []ProviderRoute

// For returns the provider for name, or "" when no route covers it. The longest
// covering domain wins over shorter ones and over the default. Names compare
// case-insensitively, ignoring a wildcard prefix and a trailing dot.
func (r ProviderRoutes) For(name string) string {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "*."), ".")
	provider, longest := "", 0
	for _, route := range r {
		if len(route.Domains) == 0 && longest == 0 {
			provider = route.Provider
		}
		for _, domain := range route.Domains {
			domain = strings.TrimSuffix(domain, ".")
			if len(domain) > longest && coversName(domain, name) {
				provider, longest = route.Provider, len(domain)
			}
		}
	}
	return provider
}

// coversName reports whether name is domain itself or a name below it.
func coversName(domain, name string) bool {
	rest := len(name) - len(domain)
	return rest >= 0 && strings.EqualFold(name[rest:], domain) && (rest == 0 || name[rest-1] == '.')
}

// OnionSpec holds Tor hidden service identity keys and optional in-band CAA
// records for ACME .onion certificates (RFC 9799).
type OnionSpec struct {
	HSDirs     []string
	SecretKeys []SecretValue
	CAA        []OnionCAARecord
}

// OnionCAARecord represents one CAA record for in-band RFC 9799 section 6.4
// presentation.
type OnionCAARecord struct {
	Flags uint8
	Tag   string
	Value string
}

// IsOnionName reports whether name is in the .onion special-use TLD (RFC 7686).
func IsOnionName(name string) bool {
	return onion.IsOnionName(name)
}

type RenewSpec struct {
	BeforeExpiry time.Duration
}

type Deploy struct {
	Name           string
	Cert           string
	Chain          string
	Fullchain      string
	CredentialList string
	Key            string
	CertDER        string
	KeyDER         string
	Owner          string
	Group          string
	Mode           *fs.FileMode
	Before         string
	After          string
	// Hosts names the remote hosts the target installs on; empty means this
	// machine.
	Hosts []string
}

// DefaultHostTimeout is the Host.Timeout applied when none is configured.
const DefaultHostTimeout = 30 * time.Second

// DefaultHostRemoteCommand is the Host.RemoteCommand applied when none is
// configured.
const DefaultHostRemoteCommand = "gibcert-receive"

// Host is a remote machine that deploy targets can install material on over
// SSH. Defined by a top-level "host NAME { ... }" block.
type Host struct {
	Name          string
	Address       string        // DNS name or IP; required
	User          string        // optional ssh login user
	Port          int           // 0 = ssh default
	IdentityFile  string        // optional absolute path to ssh private key
	KnownHosts    string        // optional absolute path to a known_hosts file
	Timeout       time.Duration // ssh connect timeout; installation itself is not time-limited
	RemoteCommand string        // path of the gibcert binary on the host
}

// FindHost returns the host named name, or nil if there is none.
func (c *Config) FindHost(name string) *Host {
	for _, h := range c.Hosts {
		if h.Name == name {
			return h
		}
	}
	return nil
}

type GlobalChallenge struct {
	Type    string
	Webroot string
	Listen  string
}

func ImplicitACMEAccountName(caName string) string {
	return "ca:" + caName
}
