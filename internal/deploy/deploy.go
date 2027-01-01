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
	"io/fs"
	"os"
	"slices"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/deployapply"
	"gitfield.org/fsky/gibcert/internal/storage"
)

// Remote applies a Request on another machine. Hook output goes wherever the
// implementation sends it; warnings are written to out.
type Remote interface {
	Apply(host *config.Host, req Request, out io.Writer) (Result, error)
}

type options struct {
	remote  Remote
	hosts   map[string]*config.Host
	only    string
	recheck bool
}

// Option adjusts how Deploy treats deploy targets that name remote hosts.
type Option func(*options)

// WithRemote lets Deploy install on the given hosts through r. Without it, a
// deploy target that names a host is an error.
func WithRemote(r Remote, hosts []*config.Host) Option {
	return func(o *options) {
		o.remote = r
		o.hosts = make(map[string]*config.Host, len(hosts))
		for _, h := range hosts {
			o.hosts[h.Name] = h
		}
	}
}

// OnlyHost restricts Deploy to the targets installed on the named host,
// skipping local installs and all other hosts.
func OnlyHost(name string) Option {
	return func(o *options) { o.only = name }
}

// RecheckRemote makes Deploy contact every selected remote host, including
// those whose records show the current request installed, so drift on the
// host is repaired. Without it, such hosts are skipped.
func RecheckRemote() Option {
	return func(o *options) { o.recheck = true }
}

// Hosts returns the hosts a deploy target installs on; an empty name stands
// for this machine.
func Hosts(d *config.Deploy) []string {
	if len(d.Hosts) == 0 {
		return []string{""}
	}
	return d.Hosts
}

// Deploy installs the stored material of cert on every deploy target. Targets
// without hosts install in-process and stop at the first failure. A remote
// host whose records show the request installed, with no failure since, is
// skipped unless RecheckRemote is given. A failure on a remote host is
// recorded in the certificate metadata and the remaining hosts are still
// attempted; all failures are returned together. A target whose files were
// installed before its after hook failed is included in the results.
func Deploy(cert *config.Certificate, store *storage.Store, out io.Writer, opts ...Option) ([]Result, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	material, err := readMaterial(store, cert.Name)
	if err != nil {
		return nil, err
	}
	if err := refuseRevoked(store, cert.Name, material); err != nil {
		return nil, err
	}

	var results []Result
	var remoteErrs []error
	// stop ends the run, keeping the remote failures collected so far.
	stop := func(err error) ([]Result, error) {
		return results, errors.Join(append(remoteErrs, err)...)
	}
	state, err := store.LoadCertDeployState(cert.Name)
	if err != nil {
		return nil, fmt.Errorf("load deploy state: %w", err)
	}
	for _, d := range cert.Deploys {
		req, err := NewRequest(cert.Name, d, material)
		if err != nil {
			return stop(fmt.Errorf("deploy %q: stage: %w", d.Name, err))
		}
		for _, host := range Hosts(d) {
			if o.only != "" && host != o.only {
				continue
			}
			if host == "" {
				req.Unseen = UnseenKinds(state, req, host)
				r, err := Apply(req, ApplyOptions{Out: out})
				if err != nil {
					if len(r.Changed) > 0 {
						results = append(results, r)
					}
					return stop(fmt.Errorf("deploy %q: %w", d.Name, err))
				}
				results = append(results, r)
				upsertDeployRecordsSlice(&state.Deploys, RequestRecords(req, "", timeNow()))
				if err := store.SaveCertDeployState(cert.Name, *state); err != nil {
					return stop(fmt.Errorf("deploy %q: save deploy state: %w", d.Name, err))
				}
				continue
			}

			h, ok := o.hosts[host]
			if o.remote == nil || !ok {
				return stop(fmt.Errorf("deploy %q: host %q is not available for remote deploy", d.Name, host))
			}
			recorded := RecordedOnHost(state, req, host)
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
				if serr := store.SaveCertDeployState(cert.Name, *state); serr != nil {
					remoteErrs = append(remoteErrs, fmt.Errorf("deploy %q on host %q: save deploy state: %w", d.Name, host, serr))
				}
				continue
			}
			results = append(results, r)
			clearFailureSlice(&state.Failures, d.Name, host)
			upsertDeployRecordsSlice(&state.Deploys, RequestRecords(req, host, now))
			if err := store.SaveCertDeployState(cert.Name, *state); err != nil {
				remoteErrs = append(remoteErrs, fmt.Errorf("deploy %q on host %q: save deploy state: %w", d.Name, host, err))
			}
		}
	}
	return results, errors.Join(remoteErrs...)
}

// readMaterial reads the canonical material to deploy. A separate deployer does
// not hold the state lock, so it can catch the moment in which an issuer moves
// new files into place, and looks again. Files that still do not match are from
// an interrupted update, and are not deployed.
func readMaterial(store *storage.Store, name string) (Material, error) {
	for attempt := 1; ; attempt++ {
		m, err := store.ReadCertMaterial(name)
		if !errors.Is(err, storage.ErrMaterialMismatch) {
			return m, err
		}
		if attempt == 5 {
			return m, fmt.Errorf("%w; run `gibcert renew` to repair them", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// refuseRevoked returns an error if m is recorded as revoked, or if that cannot
// be told. Copies deployed before the revocation are left in place: removing
// them would take the service down before there is a replacement.
func refuseRevoked(store *storage.Store, name string, m Material) error {
	meta, err := store.LoadCertMeta(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check whether the certificate was revoked: %w", err)
	}
	leaf, err := m.Leaf()
	if err != nil {
		return err
	}
	if meta.Revoked(leaf.SerialNumber.String()) {
		return fmt.Errorf("certificate %s was revoked at %s and is not deployed; run `gibcert renew` to replace it", name, meta.RevokedAt.Format(time.RFC3339))
	}
	return nil
}

// derVariants converts the canonical PEM material to DER for any DER deploy
// targets configured on d. Conversions are computed only when the matching
// destination is set.
func derVariants(d *config.Deploy, srcCert, srcKey []byte) (derCert, derKey []byte, err error) {
	if d.CertDER != "" {
		derCert, err = CertPEMToDER(srcCert)
		if err != nil {
			return nil, nil, fmt.Errorf("cert-der: %w", err)
		}
	}
	if d.KeyDER != "" {
		derKey, err = KeyPEMToDER(srcKey)
		if err != nil {
			return nil, nil, fmt.Errorf("key-der: %w", err)
		}
	}
	return derCert, derKey, nil
}

var timeNow = func() time.Time { return time.Now().UTC() }

func upsertDeployRecordsSlice(deploys *[]storage.CertDeployMeta, records []storage.CertDeployMeta) {
	for _, rec := range records {
		replaced := false
		for i := range *deploys {
			existing := &(*deploys)[i]
			if existing.Target == rec.Target && existing.Host == rec.Host && existing.Kind == rec.Kind && existing.Path == rec.Path {
				(*deploys)[i] = rec
				replaced = true
				break
			}
		}
		if !replaced {
			*deploys = append(*deploys, rec)
		}
	}
}

// noteFailureSlice records a failed attempt for the target on host, keeping
// the time of the first failure of an unbroken streak.
func noteFailureSlice(failures *[]storage.CertDeployFailure, target, host string, err error, now time.Time) {
	for i := range *failures {
		f := &(*failures)[i]
		if f.Target == target && f.Host == host {
			f.At, f.Error = now, err.Error()
			return
		}
	}
	*failures = append(*failures, storage.CertDeployFailure{
		Target: target, Host: host, Since: now, At: now, Error: err.Error(),
	})
}

func clearFailureSlice(failures *[]storage.CertDeployFailure, target, host string) {
	*failures = slices.DeleteFunc(*failures, func(f storage.CertDeployFailure) bool {
		return f.Target == target && f.Host == host
	})
}

func deployRecordCurrentSlice(deploys []storage.CertDeployMeta, rec storage.CertDeployMeta) bool {
	for _, existing := range deploys {
		if existing.Target == rec.Target &&
			existing.Host == rec.Host &&
			existing.Kind == rec.Kind &&
			existing.Path == rec.Path &&
			existing.SHA256 == rec.SHA256 {
			return true
		}
	}
	return false
}

// DesiredMode is the mode a deployed file gets: the explicit deploy mode, else
// the mode of the file it replaces, else the default. An inherited private-key
// mode loses the other-access and execute bits that an explicit private-key
// mode must not have; group access is kept.
func DesiredMode(defaultMode fs.FileMode, existing os.FileInfo, d *config.Deploy) (fs.FileMode, error) {
	return deployapply.DesiredMode(defaultMode, existing, d.Mode)
}
