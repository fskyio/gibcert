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

package deploy

import (
	"fmt"
	"io/fs"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/deployapply"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// Re-export the pure applier types so controller callers can import deploy.
type (
	File         = deployapply.File
	Request      = deployapply.Request
	Result       = deployapply.Result
	ApplyOptions = deployapply.ApplyOptions
)

const HookAPIVersion = deployapply.HookAPIVersion

// Apply delegates local request application to internal/deployapply.
func Apply(req Request, opts ApplyOptions) (Result, error) {
	return deployapply.Apply(req, opts)
}

// RunReload executes a once-per-run reload command.
func RunReload(command string, changedCerts []string) error {
	return deployapply.RunReload(command, changedCerts)
}

// ModeDiffers reports whether a file with permission bits have needs a chmod
// to get want.
func ModeDiffers(have, want fs.FileMode) bool {
	return deployapply.ModeDiffers(have, want)
}

// InheritTrusted reports whether a private key deployed to dst may inherit
// the attributes of existing.
func InheritTrusted(dst string, existing fs.FileInfo) (bool, error) {
	return deployapply.InheritTrusted(dst, existing)
}

// Material is the canonical PEM material of one certificate.
type Material struct {
	Cert           []byte
	Chain          []byte
	Fullchain      []byte
	CredentialList []byte
	Key            []byte
}

// NewRequest builds the request that installs m for the deploy target d,
// converting to DER for any DER destinations. The returned request does not
// reference d.
func NewRequest(cert string, d *config.Deploy, m Material) (Request, error) {
	derCert, derKey, err := derVariants(d, m.Cert, m.Key)
	if err != nil {
		return Request{}, err
	}
	req := Request{
		Cert:   cert,
		Target: d.Name,
		Owner:  d.Owner,
		Group:  d.Group,
		Before: d.Before,
		After:  d.After,
	}
	if d.Mode != nil {
		mode := *d.Mode
		req.Mode = &mode
	}
	for _, f := range []File{
		{Kind: "cert", Path: d.Cert, Data: m.Cert},
		{Kind: "chain", Path: d.Chain, Data: m.Chain},
		{Kind: "fullchain", Path: d.Fullchain, Data: m.Fullchain},
		{Kind: "credential-list", Path: d.CredentialList, Data: m.CredentialList},
		{Kind: "key", Path: d.Key, Data: m.Key},
		{Kind: "cert-der", Path: d.CertDER, Data: derCert},
		{Kind: "key-der", Path: d.KeyDER, Data: derKey},
	} {
		if f.Path != "" {
			req.Files = append(req.Files, f)
		}
	}
	return req, nil
}

// RequestRecords returns the deploy metadata describing r as installed on host
// at the given time. Only destinations that carry material are recorded. An
// empty host means this machine.
func RequestRecords(r Request, host string, at time.Time) []storage.CertDeployMeta {
	var mode *fs.FileMode
	if r.Mode != nil {
		m := *r.Mode
		mode = &m
	}
	var records []storage.CertDeployMeta
	for _, k := range deployapply.FileKinds {
		f := r.FileByKind(k.Name)
		if f.Path == "" || len(f.Data) == 0 {
			continue
		}
		records = append(records, storage.CertDeployMeta{
			Target: r.Target, Host: host, Kind: f.Kind, Path: f.Path,
			SHA256: storage.SHA256Hex(f.Data), At: at,
			Owner: r.Owner, Group: r.Group, Mode: mode,
		})
	}
	return records
}

// UnseenKinds returns the kinds of r that st does not record as already
// installed, with identical content, on host.
func UnseenKinds(st *storage.DeployState, r Request, host string) []string {
	var deploys []storage.CertDeployMeta
	if st != nil {
		deploys = st.Deploys
	}
	return unseenKindsSlice(deploys, r, host)
}

func unseenKindsSlice(deploys []storage.CertDeployMeta, r Request, host string) []string {
	var kinds []string
	for _, rec := range RequestRecords(r, host, time.Time{}) {
		if !deployRecordCurrentSlice(deploys, rec) {
			kinds = append(kinds, rec.Kind)
		}
	}
	return kinds
}

// HostRecord is what the certificate metadata says about a request on a
// remote host, which gibcert does not inspect before deploying.
type HostRecord struct {
	// Unseen lists the kinds not recorded as installed with this content.
	Unseen []string
	// Failure is the recorded failure of the latest attempt, if any.
	Failure *storage.CertDeployFailure
	// Attrs lists the owner, group, and mode the request sets that differ
	// from what was recorded, as "KIND chown OWNER", "KIND chgrp GROUP", and
	// "KIND chmod MODE".
	Attrs []string
}

// Current reports whether the records show the request fully installed.
func (h HostRecord) Current() bool {
	return len(h.Unseen) == 0 && h.Failure == nil && len(h.Attrs) == 0
}

// RecordedOnHost summarizes the records of r on the remote host. An attribute
// the request leaves unset is not compared: the receiver leaves it alone, so
// whatever was recorded before still holds.
func RecordedOnHost(st *storage.DeployState, r Request, host string) HostRecord {
	if st == nil {
		return recordedOnHostSlices(nil, nil, r, host)
	}
	return recordedOnHostSlices(st.Deploys, st.Failures, r, host)
}

func recordedOnHostSlices(deploys []storage.CertDeployMeta, failures []storage.CertDeployFailure, r Request, host string) HostRecord {
	h := HostRecord{Unseen: unseenKindsSlice(deploys, r, host)}
	for i := range failures {
		if f := &failures[i]; f.Target == r.Target && f.Host == host {
			h.Failure = f
			break
		}
	}
	for _, want := range RequestRecords(r, host, time.Time{}) {
		for _, rec := range deploys {
			if rec.Target != want.Target || rec.Host != want.Host || rec.Kind != want.Kind || rec.Path != want.Path {
				continue
			}
			if r.Owner != "" && rec.Owner != r.Owner {
				h.Attrs = append(h.Attrs, want.Kind+" chown "+r.Owner)
			}
			if r.Group != "" && rec.Group != r.Group {
				h.Attrs = append(h.Attrs, want.Kind+" chgrp "+r.Group)
			}
			if r.Mode != nil && (rec.Mode == nil || *rec.Mode != *r.Mode) {
				h.Attrs = append(h.Attrs, fmt.Sprintf("%s chmod %#o", want.Kind, *r.Mode))
			}
			break
		}
	}
	return h
}
