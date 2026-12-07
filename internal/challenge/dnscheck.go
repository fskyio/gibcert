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
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

type DNSChecker struct {
	Interval time.Duration

	lookupNS      func(ctx context.Context, domain string) ([]string, error)
	lookupHost    func(ctx context.Context, host string) ([]string, error)
	lookupTXTAt   func(ctx context.Context, nsAddr, fqdn string) ([]string, error)
	lookupCNAMEAt func(ctx context.Context, nsAddr, fqdn string) (string, error)
}

const cnameChaseMaxHops = 5

func (c *DNSChecker) Wait(ctx context.Context, fqdn, expected string, timeout time.Duration) error {
	if timeout <= 0 {
		return nil
	}
	lookupNS := c.lookupNS
	if lookupNS == nil {
		lookupNS = defaultLookupNS
	}
	lookupHost := c.lookupHost
	if lookupHost == nil {
		lookupHost = defaultLookupHost
	}
	lookupTXTAt := c.lookupTXTAt
	if lookupTXTAt == nil {
		lookupTXTAt = defaultLookupTXTAt
	}
	lookupCNAMEAt := c.lookupCNAMEAt
	if lookupCNAMEAt == nil {
		lookupCNAMEAt = defaultLookupCNAMEAt
	}
	interval := c.Interval
	if interval <= 0 {
		interval = 4 * time.Second
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target, nsGroups, err := followCNAMEs(ctx, fqdn, lookupNS, lookupHost, lookupCNAMEAt)
	if err != nil {
		return err
	}
	if len(nsGroups) == 0 {
		return fmt.Errorf("no usable nameserver addresses for %s", target)
	}

	var lastErr error
	for {
		ok, err := allNSHaveTXT(ctx, target, expected, nsGroups, lookupTXTAt)
		if err != nil {
			lastErr = err
		} else if ok {
			return nil
		}

		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("propagation timeout waiting for %s: %w", target, lastErr)
			}
			return fmt.Errorf("propagation timeout waiting for %s on %v", target, flattenNSGroups(nsGroups))
		case <-time.After(interval):
		}
	}
}

type nsAddrGroup struct {
	host  string
	addrs []string
}

func flattenNSGroups(groups []nsAddrGroup) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g.addrs...)
	}
	return out
}

func followCNAMEs(
	ctx context.Context,
	fqdn string,
	lookupNS func(ctx context.Context, domain string) ([]string, error),
	lookupHost func(ctx context.Context, host string) ([]string, error),
	lookupCNAMEAt func(ctx context.Context, nsAddr, fqdn string) (string, error),
) (string, []nsAddrGroup, error) {
	target := strings.TrimSuffix(fqdn, ".")
	for hops := 0; hops < cnameChaseMaxHops; hops++ {
		_, nsHosts, err := findZoneNS(ctx, target, lookupNS)
		if err != nil {
			return "", nil, fmt.Errorf("find authoritative nameservers for %s: %w", target, err)
		}
		nsGroups, err := resolveNSGroups(ctx, nsHosts, lookupHost)
		if err != nil {
			return "", nil, fmt.Errorf("resolve nameservers for %s: %w", target, err)
		}
		if len(nsGroups) == 0 {
			return "", nil, fmt.Errorf("no usable nameserver addresses for %s", target)
		}
		var cname string
		var cnameErr error
		resolvedCNAME := false
		for _, g := range nsGroups {
			for _, addr := range g.addrs {
				c, err := lookupCNAMEAt(ctx, addr, target)
				if err == nil {
					cname = c
					resolvedCNAME = true
					break
				}
				cnameErr = err
			}
			if resolvedCNAME {
				break
			}
		}
		if !resolvedCNAME {
			return "", nil, fmt.Errorf("CNAME lookup for %s: %w", target, cnameErr)
		}
		if cname == "" || strings.EqualFold(cname, target) {
			return target, nsGroups, nil
		}
		target = cname
	}
	return "", nil, fmt.Errorf("CNAME chain starting at %s exceeded %d hops", fqdn, cnameChaseMaxHops)
}

// allNSHaveTXT verifies that every authoritative nameserver host has the
// expected TXT record. A dual-stack nameserver may have both IPv4 and IPv6
// addresses; on single-stack hosts one address family fails to dial, so a
// nameserver succeeds as soon as one of its addresses responds with the
// expected TXT, while any successful response missing the TXT fails the check.
func allNSHaveTXT(ctx context.Context, fqdn, expected string, nsGroups []nsAddrGroup, lookup func(ctx context.Context, nsAddr, fqdn string) ([]string, error)) (bool, error) {
	var lastErr error
	for _, g := range nsGroups {
		responded := false
		var groupErr error
		for _, addr := range g.addrs {
			txts, err := lookup(ctx, addr, fqdn)
			if err != nil {
				groupErr = fmt.Errorf("query %s: %w", addr, err)
				continue
			}
			responded = true
			found := false
			for _, t := range txts {
				if t == expected {
					found = true
					break
				}
			}
			if !found {
				return false, nil
			}
			break
		}
		if !responded {
			lastErr = groupErr
			return false, lastErr
		}
	}
	return true, lastErr
}

func findZoneNS(ctx context.Context, fqdn string, lookupNS func(ctx context.Context, domain string) ([]string, error)) (string, []string, error) {
	name := strings.TrimSuffix(fqdn, ".")
	for {
		ns, err := lookupNS(ctx, name)
		if err == nil && len(ns) > 0 {
			return name, ns, nil
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return "", nil, fmt.Errorf("no NS records found for any parent of %s", fqdn)
		}
		name = name[i+1:]
		if name == "" {
			return "", nil, fmt.Errorf("no NS records found for any parent of %s", fqdn)
		}
	}
}

func resolveNSGroups(ctx context.Context, hosts []string, lookupHost func(ctx context.Context, host string) ([]string, error)) ([]nsAddrGroup, error) {
	var groups []nsAddrGroup
	var firstErr error
	for _, h := range hosts {
		cleanHost := strings.TrimSuffix(h, ".")
		ips, err := lookupHost(ctx, cleanHost)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		seen := make(map[string]struct{}, len(ips))
		var addrs []string
		for _, ip := range ips {
			addr := net.JoinHostPort(ip, "53")
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			addrs = append(addrs, addr)
		}
		if len(addrs) > 0 {
			groups = append(groups, nsAddrGroup{host: cleanHost, addrs: addrs})
		}
	}
	if len(groups) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return groups, nil
}

func rootDNSName(name string) string {
	if name == "" || strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

func defaultLookupNS(ctx context.Context, domain string) ([]string, error) {
	ns, err := net.DefaultResolver.LookupNS(ctx, rootDNSName(domain))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && (dnsErr.IsNotFound || dnsErr.Err == "no such host") {
			return nil, nil
		}
		return nil, err
	}
	hosts := make([]string, 0, len(ns))
	for _, n := range ns {
		hosts = append(hosts, n.Host)
	}
	return hosts, nil
}

func defaultLookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, rootDNSName(host))
}

func defaultLookupCNAMEAt(ctx context.Context, nsAddr, fqdn string) (string, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, nsAddr)
		},
	}
	cname, err := r.LookupCNAME(ctx, rootDNSName(fqdn))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && (dnsErr.IsNotFound || dnsErr.Err == "no such host") {
			return "", nil
		}
		return "", err
	}
	cname = strings.TrimSuffix(cname, ".")
	if strings.EqualFold(cname, strings.TrimSuffix(fqdn, ".")) {
		return "", nil
	}
	return cname, nil
}

func defaultLookupTXTAt(ctx context.Context, nsAddr, fqdn string) ([]string, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, nsAddr)
		},
	}
	txts, err := r.LookupTXT(ctx, rootDNSName(fqdn))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && (dnsErr.IsNotFound || dnsErr.Err == "no such host") {
			return nil, nil
		}
		return nil, err
	}
	return txts, nil
}
