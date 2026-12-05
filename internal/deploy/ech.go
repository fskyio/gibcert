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
	"os"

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
func RecordedECHOnHost(meta *storage.ECHMeta, r Request, host string) HostRecord {
	if meta == nil {
		return recordedOnHostSlices(nil, nil, r, host)
	}
	return recordedOnHostSlices(meta.Deploys, meta.DeployFailures, r, host)
}

// UnseenECHKinds returns the kinds of r that meta does not record as already
// installed, with identical content, on host.
func UnseenECHKinds(meta *storage.ECHMeta, r Request, host string) []string {
	if meta == nil {
		return unseenKindsSlice(nil, r, host)
	}
	return unseenKindsSlice(meta.Deploys, r, host)
}

// DeployECH installs m for every deploy target of e (local and remote),
// recording deploy outcomes and remote failures in ech/<name>/meta.json.
func DeployECH(e *config.ECH, store *storage.Store, m ECHMaterial, out io.Writer, opts ...Option) ([]Result, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	meta, err := store.LoadECHMeta(e.Name)
	if errors.Is(err, os.ErrNotExist) {
		meta = &storage.ECHMeta{Name: e.Name}
	} else if err != nil {
		return nil, fmt.Errorf("load ech metadata: %w", err)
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
				req.Unseen = unseenKindsSlice(meta.Deploys, req, host)
				r, err := Apply(req, ApplyOptions{Out: out})
				if err != nil {
					if len(r.Changed) > 0 {
						results = append(results, r)
					}
					return stop(fmt.Errorf("deploy %q: %w", d.Name, err))
				}
				results = append(results, r)
				upsertDeployRecordsSlice(&meta.Deploys, req.Records("", timeNow()))
				if err := store.SaveECHMeta(e.Name, *meta); err != nil {
					return stop(fmt.Errorf("deploy %q: save metadata: %w", d.Name, err))
				}
				continue
			}

			h, ok := o.hosts[host]
			if o.remote == nil || !ok {
				return stop(fmt.Errorf("deploy %q: host %q is not available for remote deploy", d.Name, host))
			}
			recorded := RecordedECHOnHost(meta, req, host)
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
				noteFailureSlice(&meta.DeployFailures, d.Name, host, err, now)
				if serr := store.SaveECHMeta(e.Name, *meta); serr != nil {
					remoteErrs = append(remoteErrs, fmt.Errorf("deploy %q on host %q: save metadata: %w", d.Name, host, serr))
				}
				continue
			}
			results = append(results, r)
			clearFailureSlice(&meta.DeployFailures, d.Name, host)
			upsertDeployRecordsSlice(&meta.Deploys, req.Records(host, now))
			if err := store.SaveECHMeta(e.Name, *meta); err != nil {
				remoteErrs = append(remoteErrs, fmt.Errorf("deploy %q on host %q: save metadata: %w", d.Name, host, err))
			}
		}
	}
	return results, errors.Join(remoteErrs...)
}
