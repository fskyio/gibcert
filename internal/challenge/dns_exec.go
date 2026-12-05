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
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
)

type DNSExec struct {
	Provider *config.Provider
	Out      io.Writer

	mu     sync.Mutex
	client *gibDNSClient
}

const (
	defaultDNSExecCleanupWait = 30 * time.Second
)

func (d *DNSExec) Present(ctx context.Context, req Request) (func(), error) {
	timeout := gibDNSOperationTimeout
	if req.Timeout > 0 && req.Timeout < timeout {
		timeout = req.Timeout
	}
	pctx, cancel := contextWithTimeout(ctx, timeout)
	defer cancel()
	params := gibDNSPatchParams{
		Key:  gibDNSKey{Owner: ensureDot(req.FQDN), Type: "TXT"},
		Add:  []string{quoteGibDNSTXT(req.Value)},
		Zone: d.zone(),
	}
	if err := d.gibDNSClient().patch(pctx, params); err != nil {
		return nil, err
	}
	return func() {
		cctx, cancel := context.WithTimeout(context.Background(), dnsExecCleanupTimeout(req.Timeout))
		defer cancel()
		params := gibDNSPatchParams{
			Key:    gibDNSKey{Owner: ensureDot(req.FQDN), Type: "TXT"},
			Remove: []string{quoteGibDNSTXT(req.Value)},
			Zone:   d.zone(),
		}
		if err := d.gibDNSClient().patch(cctx, params); err != nil && d.Out != nil {
			fmt.Fprintf(d.Out, "warning: dns exec cleanup failed: %v\n", err)
		}
	}, nil
}

func (d *DNSExec) Capabilities(ctx context.Context) (GibDNSCapabilities, error) {
	return d.gibDNSClient().capabilities(ctx)
}

func (d *DNSExec) AddRecord(ctx context.Context, req EditRequest) error {
	ctx, cancel := contextWithTimeout(ctx, gibDNSOperationTimeout)
	defer cancel()
	params := gibDNSPatchParams{
		Key:  gibDNSKey{Owner: ensureDot(req.Owner), Type: req.RecordType},
		Add:  []string{req.RData},
		Zone: d.zone(),
	}
	if req.TTL > 0 {
		params.TTL = &req.TTL
		params.TTLPolicy = "exact"
	}
	return d.gibDNSClient().patch(ctx, params)
}

func (d *DNSExec) RemoveRecord(ctx context.Context, req EditRequest) error {
	ctx, cancel := contextWithTimeout(ctx, gibDNSOperationTimeout)
	defer cancel()
	return d.gibDNSClient().patch(ctx, gibDNSPatchParams{
		Key:    gibDNSKey{Owner: ensureDot(req.Owner), Type: req.RecordType},
		Remove: []string{req.RData},
		Zone:   d.zone(),
	})
}

// ApplyEdits groups ops targeting the same RRset into single rrset.patch
// requests and submits multi-RRset edits through rrset.batch when the provider
// supports gibdns/draft-02 batching.
func (d *DNSExec) ApplyEdits(ctx context.Context, ops []EditOp) error {
	if len(ops) == 0 {
		return nil
	}
	type rrsetBucket struct {
		key    gibDNSKey
		add    []string
		remove []string
		ttl    int
	}
	order := make([]string, 0, len(ops))
	buckets := make(map[string]*rrsetBucket, len(ops))
	for _, op := range ops {
		owner := ensureDot(op.Owner)
		typ := strings.ToUpper(op.RecordType)
		id := strings.ToLower(owner) + "|" + typ
		b, ok := buckets[id]
		if !ok {
			b = &rrsetBucket{key: gibDNSKey{Owner: owner, Type: typ}}
			buckets[id] = b
			order = append(order, id)
		}
		if op.Remove {
			b.add = removeExactString(b.add, op.RData)
			if !containsString(b.remove, op.RData) {
				b.remove = append(b.remove, op.RData)
			}
		} else {
			b.remove = removeExactString(b.remove, op.RData)
			if !containsString(b.add, op.RData) {
				b.add = append(b.add, op.RData)
			}
			if op.TTL > 0 {
				b.ttl = op.TTL
			}
		}
	}
	patches := make([]gibDNSPatchParams, 0, len(order))
	for _, id := range order {
		b := buckets[id]
		if len(b.add) == 0 && len(b.remove) == 0 {
			continue
		}
		p := gibDNSPatchParams{
			Key:    b.key,
			Add:    b.add,
			Remove: b.remove,
			Zone:   d.zone(),
		}
		if len(b.add) > 0 && b.ttl > 0 {
			ttl := b.ttl
			p.TTL = &ttl
			p.TTLPolicy = "exact"
		}
		patches = append(patches, p)
	}
	if len(patches) == 0 {
		return nil
	}
	pctx, cancel := contextWithTimeout(ctx, gibDNSOperationTimeout)
	defer cancel()
	client := d.gibDNSClient()
	caps, err := client.capabilities(pctx)
	if err != nil {
		return err
	}
	if len(patches) > 1 && caps.Supports("rrset.batch") && caps.Features.ConcurrentSafePatch && withinBatchLimit(caps, len(patches)) {
		batchOps := make([]gibDNSBatchOp, len(patches))
		for i, p := range patches {
			batchOps[i] = gibDNSBatchOp{Method: "rrset.patch", Params: p}
		}
		if _, err := client.batch(pctx, batchOps, d.zone()); err == nil {
			return nil
		} else if !isCrossZoneBatchError(err, d.zone()) {
			return err
		}
	}
	var errs []error
	for _, p := range patches {
		if err := client.patch(pctx, p); err != nil {
			errs = append(errs, fmt.Errorf("patch %s %s: %w", p.Key.Owner, p.Key.Type, err))
		}
	}
	return joinErrors(errs)
}

func (d *DNSExec) GetRRSet(ctx context.Context, owner, recordType string) (RRSet, error) {
	pctx, cancel := contextWithTimeout(ctx, gibDNSOperationTimeout)
	defer cancel()
	return d.gibDNSClient().getRRSet(pctx, owner, recordType, d.zone())
}

func (d *DNSExec) ReplaceRRSet(ctx context.Context, rrset RRSet, opts ReplaceOptions) (int, error) {
	pctx, cancel := contextWithTimeout(ctx, gibDNSOperationTimeout)
	defer cancel()
	params := buildGibDNSReplaceParams(rrset, opts, d.zone())
	res, err := d.gibDNSClient().replace(pctx, params)
	if err != nil {
		return 0, err
	}
	if res.RRSet != nil && res.RRSet.TTL != nil {
		return *res.RRSet.TTL, nil
	}
	return 0, nil
}

func (d *DNSExec) ReplaceRRSets(ctx context.Context, ops []RRSetReplaceOp) ([]int, error) {
	if len(ops) == 0 {
		return nil, nil
	}
	if len(ops) == 1 {
		ttl, err := d.ReplaceRRSet(ctx, ops[0].RRSet, ops[0].Options)
		return []int{ttl}, err
	}
	pctx, cancel := contextWithTimeout(ctx, gibDNSOperationTimeout)
	defer cancel()
	client := d.gibDNSClient()
	caps, err := client.capabilities(pctx)
	if err != nil {
		return nil, err
	}
	if caps.Supports("rrset.batch") && withinBatchLimit(caps, len(ops)) && !hasDuplicateReplaceKeys(ops) {
		batchOps := make([]gibDNSBatchOp, len(ops))
		for i, op := range ops {
			batchOps[i] = gibDNSBatchOp{
				Method: "rrset.replace",
				Params: buildGibDNSReplaceParams(op.RRSet, op.Options, ""),
			}
		}
		results, err := client.batch(pctx, batchOps, d.zone())
		if err == nil {
			ttls := make([]int, len(results))
			for i, r := range results {
				if r.RRSet != nil && r.RRSet.TTL != nil {
					ttls[i] = *r.RRSet.TTL
				}
			}
			return ttls, nil
		}
		if !isCrossZoneBatchError(err, d.zone()) {
			return nil, err
		}
	}
	ttls := make([]int, len(ops))
	for i, op := range ops {
		ttl, err := d.ReplaceRRSet(ctx, op.RRSet, op.Options)
		if err != nil {
			return ttls, fmt.Errorf("replace %s %s: %w", op.RRSet.Owner, op.RRSet.Type, err)
		}
		ttls[i] = ttl
	}
	return ttls, nil
}

func buildGibDNSReplaceParams(rrset RRSet, opts ReplaceOptions, zone string) gibDNSReplaceParams {
	rdata := make([]string, len(rrset.RData))
	copy(rdata, rrset.RData)
	wireSet := gibDNSRRSet{
		Owner: ensureDot(rrset.Owner),
		Type:  strings.ToUpper(rrset.Type),
		RData: rdata,
	}
	params := gibDNSReplaceParams{
		RRSet:      wireSet,
		Zone:       zone,
		IfRevision: opts.IfRevision,
		IfAbsent:   opts.IfAbsent,
	}
	if len(rdata) > 0 && rrset.TTL > 0 {
		ttl := rrset.TTL
		params.RRSet.TTL = &ttl
		if opts.TTLPolicy != "" {
			params.TTLPolicy = opts.TTLPolicy
		} else {
			params.TTLPolicy = "exact"
		}
	}
	return params
}

func withinBatchLimit(caps GibDNSCapabilities, n int) bool {
	if caps.Constraints != nil && caps.Constraints.MaximumBatchOps != nil {
		return n <= *caps.Constraints.MaximumBatchOps
	}
	return true
}

func hasDuplicateReplaceKeys(ops []RRSetReplaceOp) bool {
	seen := make(map[string]bool, len(ops))
	for _, op := range ops {
		k := strings.ToLower(ensureDot(op.RRSet.Owner)) + "|" + strings.ToUpper(op.RRSet.Type)
		if seen[k] {
			return true
		}
		seen[k] = true
	}
	return false
}

// isCrossZoneBatchError reports whether a batch without an explicit zone failed
// because its operations resolved to different zones on the provider.
func isCrossZoneBatchError(err error, explicitZone string) bool {
	if explicitZone != "" {
		return false
	}
	var ge *GibDNSError
	if !asGibDNSError(err, &ge) || ge.Code != "invalid_request" {
		return false
	}
	return strings.Contains(strings.ToLower(ge.Message), "zone")
}

func asGibDNSError(err error, dst **GibDNSError) bool {
	if err == nil {
		return false
	}
	if ge, ok := err.(*GibDNSError); ok {
		*dst = ge
		return true
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func removeExactString(list []string, target string) []string {
	out := list[:0]
	for _, s := range list {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

func joinErrors(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	if len(errs) == 1 {
		return errs[0]
	}
	var b strings.Builder
	for i, e := range errs {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(e.Error())
	}
	return fmt.Errorf("%s", b.String())
}

func (d *DNSExec) gibDNSClient() *gibDNSClient {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client == nil {
		d.client = &gibDNSClient{provider: d.Provider, out: d.Out}
	}
	return d.client
}

func (d *DNSExec) zone() string {
	if d.Provider == nil {
		return ""
	}
	zone := firstField(d.Provider, "zone")
	if zone == "" {
		return ""
	}
	return ensureDot(zone)
}

func dnsExecCleanupTimeout(timeout time.Duration) time.Duration {
	if timeout > 0 && timeout < defaultDNSExecCleanupWait {
		return timeout
	}
	return defaultDNSExecCleanupWait
}

type limitedOutput struct {
	Limit     int
	Truncated bool
	buf       bytes.Buffer
}

func (l *limitedOutput) Write(p []byte) (int, error) {
	if l.Limit <= 0 {
		return len(p), nil
	}
	remaining := l.Limit - l.buf.Len()
	if remaining <= 0 {
		l.Truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = l.buf.Write(p[:remaining])
		l.Truncated = true
		return len(p), nil
	}
	_, _ = l.buf.Write(p)
	return len(p), nil
}

func (l *limitedOutput) String() string {
	out := strings.TrimSpace(l.buf.String())
	if l.Truncated {
		if out != "" {
			out += "\n"
		}
		out += "... output truncated ..."
	}
	return out
}

func firstField(p *config.Provider, name string) string {
	vals := p.Fields[name]
	if len(vals) == 0 {
		return ""
	}
	return strings.Join(vals, " ")
}

func ensureDot(s string) string {
	if strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}
