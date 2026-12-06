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
	"errors"
	"fmt"
	"io"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// ECHMaterial holds the rendered deployment payloads for one ECH block.
type ECHMaterial struct {
	Current   []byte
	Previous  []byte
	Config    []byte
	ConfigPEM []byte
	ConfigB64 []byte
	JSON      []byte
}

// ECHHosts returns the hosts an ECH deploy target installs on; an empty string
// stands for this machine.
func ECHHosts(d *config.ECHDeploy) []string {
	if len(d.Hosts) == 0 {
		return []string{""}
	}
	return d.Hosts
}

// NewECHRequest builds a Request that installs m for the ECH deploy target d.
func NewECHRequest(echName string, d *config.ECHDeploy, m ECHMaterial) Request {
	req := Request{
		Cert:   "ech:" + echName,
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
		{Kind: "ech-current", Path: d.Current, Data: m.Current},
		{Kind: "ech-previous", Path: d.Previous, Data: m.Previous},
		{Kind: "ech-config", Path: d.Config, Data: m.Config},
		{Kind: "ech-config-pem", Path: d.ConfigPEM, Data: m.ConfigPEM},
		{Kind: "ech-config-b64", Path: d.ConfigB64, Data: m.ConfigB64},
		{Kind: "ech-json", Path: d.JSON, Data: m.JSON},
	} {
		if f.Path != "" {
			req.Files = append(req.Files, f)
		}
	}
	return req
}

// RecordedECHOnHost summarizes the recorded remote deploy state of r on host.
func RecordedECHOnHost(st *storage.DeployState, r Request, host string) HostRecord {
	if st == nil {
		return recordedOnHostSlices(nil, nil, r, host)
	}
	return recordedOnHostSlices(st.Deploys, st.Failures, r, host)
}

// UnseenECHKinds returns the kinds of r that st does not record as already
// installed, with identical content, on host.
func UnseenECHKinds(st *storage.DeployState, r Request, host string) []string {
	if st == nil {
		return unseenKindsSlice(nil, r, host)
	}
	return unseenKindsSlice(st.Deploys, r, host)
}

// ECHMaterialDeployed reports whether st records that every configured local
// and remote deploy target of e currently holds m with no recorded failure.
// Two-phase --no-deploy ECH reconciliation uses this to enforce
// deploy-before-DNS publication across issuer and deployer runs.
func ECHMaterialDeployed(e *config.ECH, st *storage.DeployState, m ECHMaterial) bool {
	if st == nil {
		return len(e.Deploys) == 0
	}
	for _, d := range e.Deploys {
		req := NewECHRequest(e.Name, d, m)
		for _, host := range ECHHosts(d) {
			rec := RecordedECHOnHost(st, req, host)
			if len(rec.Unseen) > 0 || rec.Failure != nil {
				return false
			}
		}
	}
	return true
}

// DeployECH installs m for every deploy target of e (local and remote),
// recording deploy outcomes and remote failures in the separate deploy state.
func DeployECH(e *config.ECH, store *storage.Store, m ECHMaterial, out io.Writer, opts ...Option) ([]Result, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	state, err := store.LoadECHDeployState(e.Name)
	if err != nil {
		return nil, fmt.Errorf("load ech deploy state: %w", err)
	}

	var results []Result
	var remoteErrs []error
	stop := func(err error) ([]Result, error) {
		return results, errors.Join(append(remoteErrs, err)...)
	}

	for _, d := range e.Deploys {
		req := NewECHRequest(e.Name, d, m)
		for _, host := range ECHHosts(d) {
			if o.only != "" && host != o.only {
				continue
			}
			if host == "" {
				req.Unseen = unseenKindsSlice(state.Deploys, req, host)
				r, err := Apply(req, ApplyOptions{Out: out})
				if err != nil {
					if len(r.Changed) > 0 {
						results = append(results, r)
					}
					return stop(fmt.Errorf("deploy %q: %w", d.Name, err))
				}
				results = append(results, r)
				upsertDeployRecordsSlice(&state.Deploys, RequestRecords(req, "", timeNow()))
				if err := store.SaveECHDeployState(e.Name, *state); err != nil {
					return stop(fmt.Errorf("deploy %q: save deploy state: %w", d.Name, err))
				}
				continue
			}

			h, ok := o.hosts[host]
			if o.remote == nil || !ok {
				return stop(fmt.Errorf("deploy %q: host %q is not available for remote deploy", d.Name, host))
			}
			recorded := RecordedECHOnHost(state, req, host)
			if !o.recheck && recorded.Current() {
				results = append(results, Result{Target: d.Name, Host: host})
				continue
			}
			req.Unseen = recorded.Unseen
			r, err := o.remote.Apply(h, req, out)
			r.Target, r.Host = d.Name, host
			now := timeNow()
			if err != nil {
				if len(r.Changed) > 0 {
					results = append(results, r)
				}
				err = fmt.Errorf("deploy %q on host %q: %w", d.Name, host, err)
				remoteErrs = append(remoteErrs, err)
				noteFailureSlice(&state.Failures, d.Name, host, err, now)
				if serr := store.SaveECHDeployState(e.Name, *state); serr != nil {
					remoteErrs = append(remoteErrs, fmt.Errorf("deploy %q on host %q: save deploy state: %w", d.Name, host, serr))
				}
				continue
			}
			results = append(results, r)
			clearFailureSlice(&state.Failures, d.Name, host)
			upsertDeployRecordsSlice(&state.Deploys, RequestRecords(req, host, now))
			if err := store.SaveECHDeployState(e.Name, *state); err != nil {
				remoteErrs = append(remoteErrs, fmt.Errorf("deploy %q on host %q: save deploy state: %w", d.Name, host, err))
			}
		}
	}
	return results, errors.Join(remoteErrs...)
}
