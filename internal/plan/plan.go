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

package plan

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/deploy"
	"gitfield.org/fsky/gibcert/internal/ech"
	"gitfield.org/fsky/gibcert/internal/localca"
	"gitfield.org/fsky/gibcert/internal/renew"
	"gitfield.org/fsky/gibcert/internal/storage"
)

type Plan struct {
	Actions []Action
}

type Action struct {
	Subject string
	Verb    string
	Detail  string
}

func (p Plan) Empty() bool {
	return len(p.Actions) == 0
}

// Options adjusts what Compute includes in the returned Plan.
type Options struct {
	// NoDeploy omits deploy and hook actions, matching apply --no-deploy.
	NoDeploy bool
}

// Compute previews what apply would do. It works offline: remote deploy
// targets are planned from the deploy records, without contacting the hosts.
func Compute(cfg *config.Config, store *storage.Store, now time.Time) (Plan, error) {
	return ComputeWithOptions(cfg, store, now, Options{})
}

// ComputeWithOptions previews what apply would do with the given options.
func ComputeWithOptions(cfg *config.Config, store *storage.Store, now time.Time, opts Options) (Plan, error) {
	var p Plan
	for _, account := range cfg.Accounts {
		if config.CheckIssuing(cfg, account) != nil {
			continue
		}
		if action := accountAction(account, store); action != nil {
			p.Actions = append(p.Actions, *action)
		}
	}
	cas := config.CAProfiles(cfg.CAs)
	plannedImplicitAccounts := map[string]bool{}
	plannedLocalCAs := map[string]bool{}
	configuredCerts := map[string]bool{}
	// Preview certificates in the same dependency order the reconcile uses, so
	// the plan reflects execution order. Fall back to config order on the cycle
	// error Validate would already have reported.
	orderedCerts := cfg.Certificates
	if ordered, err := config.OrderCertificates(cfg.Certificates); err == nil {
		orderedCerts = ordered
	}
	for _, cert := range orderedCerts {
		configuredCerts[cert.Name] = true
		certUsesLocalCA := false
		if cert.CA != "" {
			ca := cas[cert.CA]
			if ca != nil {
				switch ca.Type {
				case "acme":
					if ca.Discontinued == "" && !plannedImplicitAccounts[ca.Name] {
						plannedImplicitAccounts[ca.Name] = true
						if action := implicitAccountAction(ca, store); action != nil {
							p.Actions = append(p.Actions, *action)
						}
					}
				case "local":
					certUsesLocalCA = true
					if !plannedLocalCAs[ca.Name] {
						plannedLocalCAs[ca.Name] = true
						if action := localCAAction(ca, store, now); action != nil {
							p.Actions = append(p.Actions, *action)
						}
					}
				}
			}
		}
		d := renew.ShouldRenew(cfg, cert, store, now)
		replaced := replacesNothing
		if d.Due {
			replaced = replacesAll
			verb := "renew"
			if d.NotAfter.IsZero() {
				verb = "issue"
			}
			if certUsesLocalCA {
				verb = "resign"
				if d.NotAfter.IsZero() {
					verb = "sign"
				}
			}
			p.Actions = append(p.Actions, Action{
				Subject: "certificate " + cert.Name,
				Verb:    verb,
				Detail:  d.Reason,
			})
			if cert.TLSA != nil {
				p.Actions = append(p.Actions, tlsaAction(cert, store))
			}
		} else {
			if reason := renew.ChainReconcileReason(cert, store); reason != "" {
				replaced = replacesChain
				p.Actions = append(p.Actions, Action{
					Subject: "chain " + cert.Name,
					Verb:    "select",
					Detail:  reason,
				})
			}
			if reason := renew.TLSAReconcileReason(cert, store); reason != "" {
				p.Actions = append(p.Actions, Action{
					Subject: "tlsa " + cert.Name,
					Verb:    "reconcile",
					Detail:  reason,
				})
			}
		}

		if !opts.NoDeploy {
			actions, err := deployActions(cert, cfg, store, replaced)
			if err != nil {
				return p, err
			}
			p.Actions = append(p.Actions, actions...)
		}
	}

	configuredECHs := map[string]bool{}
	for _, e := range cfg.ECHs {
		configuredECHs[e.Name] = true
		actions, err := echActions(e, cfg, store, now, opts)
		if err != nil {
			return p, err
		}
		p.Actions = append(p.Actions, actions...)
	}

	storedCerts, err := store.ListCertNames()
	if err != nil {
		return p, err
	}
	for _, name := range storedCerts {
		if !configuredCerts[name] {
			p.Actions = append(p.Actions, Action{
				Subject: "orphan certificate " + name,
				Verb:    "review",
				Detail:  "local state exists but certificate is not configured",
			})
		}
	}
	storedECHs, err := store.ListECHNames()
	if err != nil {
		return p, err
	}
	for _, name := range storedECHs {
		if !configuredECHs[name] {
			p.Actions = append(p.Actions, Action{
				Subject: "orphan ech " + name,
				Verb:    "review",
				Detail:  "local state exists but ech is not configured",
			})
		}
	}
	return p, nil
}

func tlsaAction(cert *config.Certificate, store *storage.Store) Action {
	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil || meta == nil || meta.TLSA == nil {
		return Action{
			Subject: "tlsa " + cert.Name,
			Verb:    "bootstrap",
			Detail:  "publish current and next-key fingerprints",
		}
	}
	return Action{
		Subject: "tlsa " + cert.Name,
		Verb:    "rotate",
		Detail:  "promote next key, publish new next-key fingerprint",
	}
}

func accountAction(account *config.Account, store *storage.Store) *Action {
	meta, err := store.LoadAccountMeta(account.Name)
	if err != nil {
		return &Action{
			Subject: "account " + account.Name,
			Verb:    "register",
			Detail:  "account metadata missing",
		}
	}
	if meta.URL == "" {
		return &Action{
			Subject: "account " + account.Name,
			Verb:    "lookup",
			Detail:  "account URL not recorded; will look up or register at CA",
		}
	}
	var changes []string
	if meta.Directory != account.Directory {
		changes = append(changes, "directory differs")
	}
	if meta.Email != account.Email {
		changes = append(changes, "email differs")
	}
	if len(changes) == 0 {
		return nil
	}
	return &Action{
		Subject: "account " + account.Name,
		Verb:    "update",
		Detail:  join(changes),
	}
}

func implicitAccountAction(ca *config.CA, store *storage.Store) *Action {
	name := config.ImplicitACMEAccountName(ca.Name)
	meta, err := store.LoadAccountMeta(name)
	if err != nil {
		return &Action{
			Subject: "account " + ca.Name,
			Verb:    "register",
			Detail:  "implicit ACME account metadata missing",
		}
	}
	if meta.URL == "" {
		return &Action{
			Subject: "account " + ca.Name,
			Verb:    "lookup",
			Detail:  "implicit ACME account URL not recorded; will look up or register at CA",
		}
	}
	var changes []string
	if meta.Directory != ca.Directory {
		changes = append(changes, "directory differs")
	}
	if meta.Email != "" {
		changes = append(changes, "email differs")
	}
	if len(changes) == 0 {
		return nil
	}
	return &Action{
		Subject: "account " + ca.Name,
		Verb:    "update",
		Detail:  "implicit ACME account " + join(changes),
	}
}

func localCAAction(ca *config.CA, store *storage.Store, now time.Time) *Action {
	status := localca.CheckCA(ca, store, now)
	if status.Ready {
		return nil
	}
	verb := "create"
	if !status.NotAfter.IsZero() {
		verb = "renew"
	}
	return &Action{
		Subject: "ca " + ca.Name,
		Verb:    verb,
		Detail:  status.Reason,
	}
}

// replacement says which stored files of a certificate apply replaces before it
// deploys them, so that their current content does not matter.
type replacement int

const (
	replacesNothing replacement = iota
	replacesChain
	replacesAll
)

func (r replacement) includes(kind string) bool {
	switch kind {
	case "chain", "fullchain", "credential-list":
		return r != replacesNothing
	}
	return r == replacesAll
}

func deployActions(cert *config.Certificate, cfg *config.Config, store *storage.Store, replaced replacement) ([]Action, error) {
	paths := store.CertPaths(cert.Name)
	src, err := readSources(paths)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pendingDeployActions(cert), nil
		}
		return nil, err
	}
	deployState, err := store.LoadCertDeployState(cert.Name)
	if err != nil {
		return nil, fmt.Errorf("load deploy state: %w", err)
	}
	material := deploy.Material{Cert: src.cert, Chain: src.chain, Fullchain: src.fullchain, CredentialList: src.credentialList, Key: src.key}

	var actions []Action
	for _, d := range cert.Deploys {
		req, reqErr := deploy.NewRequest(cert.Name, d, material)
		for _, host := range deploy.Hosts(d) {
			if host != "" {
				actions = append(actions, remoteDeployActions(cert, d, host, cfg, deployState, req, reqErr, replaced)...)
				continue
			}
			changes, content, err := plannedDeployChanges(d, src, replaced)
			if err != nil {
				return actions, fmt.Errorf("deploy %q: %w", d.Name, err)
			}
			// The after hook also runs for kinds not recorded as deployed,
			// which is how a failed hook is retried.
			var unseen []string
			if reqErr == nil {
				unseen = deploy.UnseenKinds(deployState, req, "")
			}
			label := targetLabel(cert, d, "")
			switch {
			case len(changes) > 0:
				actions = append(actions, deployTargetActions(d, label, "update", join(changes), content, content || len(unseen) > 0)...)
			case len(unseen) > 0 && d.After != "":
				actions = append(actions, deployTargetActions(d, label, "record", strings.Join(unseen, ", ")+" not recorded as deployed", false, true)...)
			}
		}
	}
	return actions, nil
}

type sources struct {
	cert           []byte
	chain          []byte
	fullchain      []byte
	credentialList []byte
	key            []byte
}

func readSources(paths storage.CertPaths) (sources, error) {
	srcCert, err := os.ReadFile(paths.Cert)
	if err != nil {
		return sources{}, err
	}
	srcChain, err := os.ReadFile(paths.Chain)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return sources{}, err
	}
	srcFullchain, err := os.ReadFile(paths.Fullchain)
	if err != nil {
		return sources{}, err
	}
	srcCredentials, err := storage.ReadCredentialList(paths)
	if err != nil {
		return sources{}, err
	}
	srcKey, err := os.ReadFile(paths.Key)
	if err != nil {
		return sources{}, err
	}
	return sources{cert: srcCert, chain: srcChain, fullchain: srcFullchain, credentialList: srcCredentials, key: srcKey}, nil
}

func pendingDeployActions(cert *config.Certificate) []Action {
	var actions []Action
	for _, d := range cert.Deploys {
		for _, host := range deploy.Hosts(d) {
			actions = append(actions, Action{
				Subject: "deploy " + targetLabel(cert, d, host),
				Verb:    "pending",
				Detail:  "certificate material not stored yet",
			})
		}
	}
	return actions
}

func targetLabel(cert *config.Certificate, d *config.Deploy, host string) string {
	label := cert.Name + "/" + d.Name
	if host != "" {
		label += "@" + host
	}
	return label
}

// deployTargetActions returns the deploy action for one target, preceded by
// its before hook when before is set and followed by its after hook when
// after is set. Apply runs the before hook only when content changes, and the
// after hook when content changes or a kind is not recorded as deployed.
func deployTargetActions(d *config.Deploy, label, verb, detail string, before, after bool) []Action {
	var actions []Action
	if before && d.Before != "" {
		actions = append(actions, Action{Subject: "hook " + label, Verb: "run", Detail: "before deploy"})
	}
	actions = append(actions, Action{Subject: "deploy " + label, Verb: verb, Detail: detail})
	if after && d.After != "" {
		actions = append(actions, Action{Subject: "hook " + label, Verb: "run", Detail: "after deploy"})
	}
	return actions
}

// remoteDeployActions plans one target on one remote host from the deploy
// records alone; the host is never contacted. Problems become actions, never
// errors.
func remoteDeployActions(cert *config.Certificate, d *config.Deploy, host string, cfg *config.Config, deployState *storage.DeployState, req deploy.Request, reqErr error, replaced replacement) []Action {
	label := targetLabel(cert, d, host)
	problem := func(verb, detail string) []Action {
		return []Action{{Subject: "deploy " + label, Verb: verb, Detail: detail}}
	}
	if cfg.FindHost(host) == nil {
		return problem("error", fmt.Sprintf("host %q is not configured", host))
	}
	dests := []struct{ kind, dst string }{
		{"cert", d.Cert}, {"chain", d.Chain}, {"fullchain", d.Fullchain}, {"credential-list", d.CredentialList},
		{"key", d.Key}, {"cert-der", d.CertDER}, {"key-der", d.KeyDER},
	}
	var kinds []string
	for _, it := range dests {
		if it.dst != "" && replaced.includes(it.kind) {
			kinds = append(kinds, it.kind)
		}
	}
	if replaced == replacesAll {
		if len(kinds) == 0 {
			return nil
		}
		return deployTargetActions(d, label, "update", strings.Join(kinds, ", "), true, true)
	}
	if reqErr != nil {
		return problem("error", reqErr.Error())
	}
	recorded := deploy.RecordedOnHost(deployState, req, host)
	for _, kind := range kinds {
		if !slices.Contains(recorded.Unseen, kind) {
			recorded.Unseen = append(recorded.Unseen, kind)
		}
	}
	if recorded.Current() {
		return nil
	}
	var changes []string
	for _, k := range recorded.Unseen {
		changes = append(changes, k+" update")
	}
	changes = append(changes, recorded.Attrs...)
	hooks := len(recorded.Unseen) > 0
	if recorded.Failure == nil {
		return deployTargetActions(d, label, "update", join(changes), hooks, hooks)
	}
	detail := "last attempt failed: " + recorded.Failure.Error
	if len(changes) > 0 {
		detail = join(changes) + "; " + detail
	}
	return deployTargetActions(d, label, "retry", detail, hooks, hooks)
}

// plannedDeployChanges lists the changes deploying d would make on this
// machine, and reports whether any of them rewrites content.
func plannedDeployChanges(d *config.Deploy, src sources, replaced replacement) ([]string, bool, error) {
	var changes []string
	content := false
	var derCert, derKey []byte
	if d.CertDER != "" {
		var err error
		if derCert, err = deploy.CertPEMToDER(src.cert); err != nil {
			return nil, false, fmt.Errorf("cert-der: %w", err)
		}
	}
	if d.KeyDER != "" {
		var err error
		if derKey, err = deploy.KeyPEMToDER(src.key); err != nil {
			return nil, false, fmt.Errorf("key-der: %w", err)
		}
	}
	items := []struct {
		name string
		dst  string
		data []byte
		mode os.FileMode
	}{
		{"cert", d.Cert, src.cert, 0o644},
		{"chain", d.Chain, src.chain, 0o644},
		{"fullchain", d.Fullchain, src.fullchain, 0o644},
		{"credential-list", d.CredentialList, src.credentialList, 0o644},
		{"key", d.Key, src.key, 0o600},
		{"cert-der", d.CertDER, derCert, 0o644},
		{"key-der", d.KeyDER, derKey, 0o600},
	}

	for _, it := range items {
		if it.dst == "" || len(it.data) == 0 {
			continue
		}
		itemChanges, itemContent, err := plannedFileChanges(it.dst, it.name, it.data, it.mode, d, replaced.includes(it.name))
		if err != nil {
			return changes, content, err
		}
		changes = append(changes, itemChanges...)
		content = content || itemContent
	}
	return changes, content, nil
}

// plannedFileChanges mirrors how a local deploy treats one destination, and
// reports whether its content changes.
func plannedFileChanges(dst, name string, data []byte, defaultMode os.FileMode, d *config.Deploy, willChange bool) ([]string, bool, error) {
	info, err := os.Lstat(dst)
	if errors.Is(err, os.ErrNotExist) {
		return []string{name + " create"}, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// A deploy never writes through a link: it replaces the link with
		// a regular file.
		return []string{name + " update"}, true, nil
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("destination %s is not a regular file", dst)
	}

	var changes []string
	content := willChange
	if !willChange {
		existing, err := os.ReadFile(dst)
		if err != nil {
			return nil, false, err
		}
		content = !bytes.Equal(existing, data)
	}
	if content {
		changes = append(changes, name+" update")
	}

	// Match staging's trust check: an unprivileged process with an explicit
	// mode cannot give a new key to another user.
	inherit := info
	if defaultMode == 0o600 &&
		(d.Mode == nil || (os.Geteuid() == 0 && (d.Owner == "" || d.Group == ""))) {
		trusted, err := deploy.InheritTrusted(dst, info)
		if err != nil {
			return nil, false, err
		}
		if !trusted {
			inherit = nil
		}
	}
	desiredMode, err := deploy.DesiredMode(defaultMode, inherit, d)
	if err != nil {
		return nil, false, err
	}
	if deploy.ModeDiffers(info.Mode().Perm(), desiredMode) {
		changes = append(changes, fmt.Sprintf("%s chmod %#o", name, desiredMode))
	}

	ownerGroupChanges, err := plannedOwnerGroupChanges(info, name, d)
	if err != nil {
		return changes, content, err
	}
	changes = append(changes, ownerGroupChanges...)
	return changes, content, nil
}

func plannedOwnerGroupChanges(info os.FileInfo, name string, d *config.Deploy) ([]string, error) {
	return plannedOwnerGroupChangesForOS(info, name, d)
}

func echActions(e *config.ECH, cfg *config.Config, store *storage.Store, now time.Time, opts Options) ([]Action, error) {
	d := ech.Evaluate(e, store, now)
	if d.MetaError != nil {
		return []Action{{
			Subject: "ech " + e.Name,
			Verb:    "error",
			Detail:  "load ech metadata: " + d.MetaError.Error(),
		}}, nil
	}

	var actions []Action
	switch {
	case d.Bootstrap:
		actions = append(actions, Action{
			Subject: "ech " + e.Name,
			Verb:    "bootstrap",
			Detail:  d.RotateReason,
		})
	case d.Rotate:
		actions = append(actions, Action{
			Subject: "ech " + e.Name,
			Verb:    "rotate",
			Detail:  d.RotateReason,
		})
	case d.PendingStage:
		actions = append(actions, Action{
			Subject: "ech " + e.Name,
			Verb:    "resume",
			Detail:  "complete pending ECH key rollout",
		})
	}
	if d.PurgeRetire {
		actions = append(actions, Action{
			Subject: "ech " + e.Name,
			Verb:    "purge",
			Detail:  "retiring ECH key grace period elapsed",
		})
	}

	if !opts.NoDeploy {
		deployActs, err := echDeployActions(e, cfg, store, d)
		if err != nil {
			return actions, err
		}
		actions = append(actions, deployActs...)
	}

	if d.DNSReconcile && !echDNSHeldBackForNoDeploy(e, store, d, opts) {
		verb := "reconcile"
		switch {
		case len(e.DNS) == 0:
			verb = "remove"
		case d.Bootstrap:
			verb = "bootstrap"
		case d.Rotate || d.PendingStage:
			verb = "publish"
		}
		actions = append(actions, Action{
			Subject: "ech-dns " + e.Name,
			Verb:    verb,
			Detail:  d.DNSReason,
		})
	}
	return actions, nil
}

// echDNSHeldBackForNoDeploy mirrors ech.Reconcile's NoDeploy deploy-before-DNS
// guard so `plan --no-deploy` does not predict DNS updates that `apply --no-deploy`
// will hold back until deploy state confirms all targets hold the staged key.
func echDNSHeldBackForNoDeploy(e *config.ECH, store *storage.Store, d ech.Decision, opts Options) bool {
	if !opts.NoDeploy || len(e.Deploys) == 0 {
		return false
	}
	if d.Bootstrap || d.Rotate {
		return true
	}
	if !d.PendingStage {
		return false
	}
	meta, err := store.LoadECHMeta(e.Name)
	if err != nil || meta == nil || meta.Staged == nil {
		return true
	}
	mat, err := ech.BuildDeployMaterial(e, store, meta, ech.BuildMaterialOptions{
		DropRetiring:        d.PurgeRetire,
		AllowMissingStandby: true,
	})
	if err != nil {
		return true
	}
	deployState, err := store.LoadECHDeployState(e.Name)
	if err != nil {
		return true
	}
	return !deploy.ECHMaterialDeployed(e, deployState, mat)
}

func echDeployActions(e *config.ECH, cfg *config.Config, store *storage.Store, d ech.Decision) ([]Action, error) {
	if len(e.Deploys) == 0 {
		return nil, nil
	}
	if d.Bootstrap {
		return pendingECHDeployActions(e), nil
	}
	meta, err := store.LoadECHMeta(e.Name)
	if errors.Is(err, os.ErrNotExist) {
		return pendingECHDeployActions(e), nil
	}
	if err != nil {
		return nil, fmt.Errorf("load ech metadata: %w", err)
	}

	deployState, err := store.LoadECHDeployState(e.Name)
	if err != nil {
		return nil, fmt.Errorf("load ech deploy state: %w", err)
	}

	var mat deploy.ECHMaterial
	var matErr error
	previousWillChange := false
	if !d.Rotate {
		mat, matErr = ech.BuildDeployMaterial(e, store, meta, ech.BuildMaterialOptions{
			DropRetiring:        d.PurgeRetire,
			AllowMissingStandby: true,
		})
		if matErr == nil && e.UsesPreviousDeploy() && len(mat.Previous) == 0 {
			previousWillChange = true
		}
	}

	var actions []Action
	for _, dep := range e.Deploys {
		ad := echDeployAsDeploy(dep)
		var req deploy.Request
		if !d.Rotate && matErr == nil {
			req = deploy.NewECHRequest(e.Name, dep, mat)
		}
		for _, host := range deploy.ECHHosts(dep) {
			if host != "" {
				actions = append(actions, remoteECHDeployActions(e, dep, host, cfg, deployState, req, matErr, d.Rotate, previousWillChange)...)
				continue
			}
			label := echTargetLabel(e, dep, "")
			if !d.Rotate && matErr != nil {
				actions = append(actions, Action{Subject: "deploy " + label, Verb: "error", Detail: matErr.Error()})
				continue
			}
			changes, content, err := plannedECHDeployChanges(dep, mat, d.Rotate, previousWillChange)
			if err != nil {
				return actions, fmt.Errorf("ech %q deploy %q: %w", e.Name, dep.Name, err)
			}
			var unseen []string
			if !d.Rotate && matErr == nil {
				unseen = deploy.UnseenECHKinds(deployState, req, "")
			}
			switch {
			case len(changes) > 0:
				actions = append(actions, deployTargetActions(ad, label, "update", join(changes), content, content || len(unseen) > 0)...)
			case len(unseen) > 0 && dep.After != "":
				actions = append(actions, deployTargetActions(ad, label, "record", strings.Join(unseen, ", ")+" not recorded as deployed", false, true)...)
			}
		}
	}
	return actions, nil
}

func pendingECHDeployActions(e *config.ECH) []Action {
	var actions []Action
	for _, dep := range e.Deploys {
		for _, host := range deploy.ECHHosts(dep) {
			actions = append(actions, Action{
				Subject: "deploy " + echTargetLabel(e, dep, host),
				Verb:    "pending",
				Detail:  "ECH key material not stored yet",
			})
		}
	}
	return actions
}

func echTargetLabel(e *config.ECH, d *config.ECHDeploy, host string) string {
	label := "ech/" + e.Name + "/" + d.Name
	if host != "" {
		label += "@" + host
	}
	return label
}

func echDeployAsDeploy(d *config.ECHDeploy) *config.Deploy {
	return &config.Deploy{
		Name:   d.Name,
		Owner:  d.Owner,
		Group:  d.Group,
		Mode:   d.Mode,
		Before: d.Before,
		After:  d.After,
	}
}

func remoteECHDeployActions(e *config.ECH, dep *config.ECHDeploy, host string, cfg *config.Config, deployState *storage.DeployState, req deploy.Request, matErr error, allWillChange, previousWillChange bool) []Action {
	label := echTargetLabel(e, dep, host)
	ad := echDeployAsDeploy(dep)
	problem := func(verb, detail string) []Action {
		return []Action{{Subject: "deploy " + label, Verb: verb, Detail: detail}}
	}
	if cfg.FindHost(host) == nil {
		return problem("error", fmt.Sprintf("host %q is not configured", host))
	}
	if allWillChange {
		dests := []struct{ kind, dst string }{
			{"ech-current", dep.Current}, {"ech-previous", dep.Previous},
			{"ech-config", dep.Config}, {"ech-config-pem", dep.ConfigPEM},
			{"ech-config-b64", dep.ConfigB64}, {"ech-json", dep.JSON},
		}
		var kinds []string
		for _, it := range dests {
			if it.dst != "" {
				kinds = append(kinds, it.kind)
			}
		}
		if len(kinds) == 0 {
			return nil
		}
		return deployTargetActions(ad, label, "update", strings.Join(kinds, ", "), true, true)
	}
	if matErr != nil {
		return problem("error", matErr.Error())
	}
	recorded := deploy.RecordedECHOnHost(deployState, req, host)
	unseen := append([]string(nil), recorded.Unseen...)
	if previousWillChange && dep.Previous != "" {
		found := false
		for _, k := range unseen {
			if k == "ech-previous" {
				found = true
				break
			}
		}
		if !found {
			unseen = append(unseen, "ech-previous")
		}
	}
	if len(unseen) == 0 && len(recorded.Attrs) == 0 && recorded.Failure == nil {
		return nil
	}
	var changes []string
	for _, k := range unseen {
		changes = append(changes, k+" update")
	}
	changes = append(changes, recorded.Attrs...)
	hooks := len(unseen) > 0
	if recorded.Failure == nil {
		return deployTargetActions(ad, label, "update", join(changes), hooks, hooks)
	}
	detail := "last attempt failed: " + recorded.Failure.Error
	if len(changes) > 0 {
		detail = join(changes) + "; " + detail
	}
	return deployTargetActions(ad, label, "retry", detail, hooks, hooks)
}

func plannedECHDeployChanges(dep *config.ECHDeploy, mat deploy.ECHMaterial, allWillChange, previousWillChange bool) ([]string, bool, error) {
	ad := echDeployAsDeploy(dep)
	items := []struct {
		name       string
		dst        string
		data       []byte
		mode       os.FileMode
		willChange bool
	}{
		{"ech-current", dep.Current, mat.Current, 0o600, allWillChange},
		{"ech-previous", dep.Previous, mat.Previous, 0o600, allWillChange || previousWillChange},
		{"ech-config", dep.Config, mat.Config, 0o644, allWillChange},
		{"ech-config-pem", dep.ConfigPEM, mat.ConfigPEM, 0o644, allWillChange},
		{"ech-config-b64", dep.ConfigB64, mat.ConfigB64, 0o644, allWillChange},
		{"ech-json", dep.JSON, mat.JSON, 0o600, allWillChange},
	}
	var changes []string
	content := false
	for _, it := range items {
		if it.dst == "" || (!it.willChange && len(it.data) == 0) {
			continue
		}
		itemChanges, itemContent, err := plannedFileChanges(it.dst, it.name, it.data, it.mode, ad, it.willChange)
		if err != nil {
			return changes, content, err
		}
		changes = append(changes, itemChanges...)
		content = content || itemContent
	}
	return changes, content, nil
}

func join(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += ", " + p
	}
	return out
}
