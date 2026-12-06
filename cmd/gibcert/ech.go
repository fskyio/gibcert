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

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/deploy"
	"gitfield.org/fsky/gibcert/internal/ech"
	"gitfield.org/fsky/gibcert/internal/lock"
	"gitfield.org/fsky/gibcert/internal/paths"
	"gitfield.org/fsky/gibcert/internal/storage"
)

const echUsage = `usage: gibcert ech list
       gibcert ech show <name>
       gibcert ech reconcile [--no-deploy] (--all | <name>...)
       gibcert ech rotate [--force] [--purge-retiring] <name>
       gibcert ech deploy [--all] [--host NAME] [--recheck] [--verbose] [<name>]
       gibcert ech export [--format b64|pem|raw|rdata] <name>`

func cmdECH(p *paths.Paths, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, echUsage)
		return 2
	}
	switch args[0] {
	case "list":
		return cmdECHList(p, args[1:])
	case "show":
		return cmdECHShow(p, args[1:])
	case "reconcile":
		return cmdECHReconcile(p, args[1:])
	case "rotate":
		return cmdECHRotate(p, args[1:])
	case "deploy":
		return cmdECHDeploy(p, args[1:])
	case "export":
		return cmdECHExport(p, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "gibcert ech: unknown command %q\n", args[0])
		fmt.Fprintln(os.Stderr, echUsage)
		return 2
	}
}

func validateECHArg(name string) error {
	if err := config.ValidateStateName(name); err != nil {
		return fmt.Errorf("invalid ech name %q: %w", name, err)
	}
	return nil
}

func findECH(cfg *config.Config, name string) (*config.ECH, error) {
	if e := cfg.FindECH(name); e != nil {
		return e, nil
	}
	return nil, fmt.Errorf("ech %q not in config", name)
}

func loadECHMetaSoft(store *storage.Store, name string) (*storage.ECHMeta, error) {
	meta, err := store.LoadECHMeta(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return meta, err
}

func cmdECHList(p *paths.Paths, args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "usage: gibcert ech list")
		return 2
	}
	cfg, cfgErr := loadCfg(p)
	store := newStore(p)
	if cfgErr != nil {
		fmt.Fprintf(os.Stderr, "warning: config unavailable (%v); showing storage-only view\n", cfgErr)
	}
	fmt.Printf("%-20s %-24s %-15s %-10s %-25s %-8s %s\n", "ECH", "PUBLIC_NAME", "KEM", "STATUS", "ROTATE_AT", "DEPLOY", "DNS")
	now := time.Now()
	configNames := map[string]struct{}{}
	if cfg != nil {
		for _, e := range cfg.ECHs {
			configNames[e.Name] = struct{}{}
			d := ech.Evaluate(e, store, now)
			meta, metaErr := loadECHMetaSoft(store, e.Name)
			status := echStatusLabel(d, metaErr)
			rotateAt := formatECHRotateAt(d)
			deployStatus := echDeploySummary(e, store, meta)
			dnsStatus := "-"
			if len(e.DNS) > 0 {
				if d.DNSReconcile {
					dnsStatus = "due"
				} else {
					dnsStatus = "ok"
				}
			}
			fmt.Printf("%-20s %-24s %-15s %-10s %-25s %-8s %s\n",
				e.Name, e.PublicName, e.Key.KEM, status, rotateAt, deployStatus, dnsStatus)
		}
	}
	storedNames, _ := store.ListECHNames()
	sort.Strings(storedNames)
	for _, name := range storedNames {
		if _, ok := configNames[name]; ok {
			continue
		}
		meta, _ := loadECHMetaSoft(store, name)
		pub := "-"
		kem := "-"
		if meta != nil && meta.Active != nil {
			pub = meta.Active.PublicName
			kem = meta.Active.KEM
		}
		fmt.Printf("%-20s %-24s %-15s %-10s %-25s %-8s %s\n", name, pub, kem, "orphan", "-", "-", "-")
	}
	if cfgErr != nil {
		return 1
	}
	return 0
}

func cmdECHShow(p *paths.Paths, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: gibcert ech show <name>")
		return 2
	}
	if err := validateECHArg(args[0]); err != nil {
		logError(err)
		return 2
	}
	store := newStore(p)
	cfg, err := loadCfg(p)
	if err != nil {
		return cmdECHShowOrphaned(store, args[0])
	}
	e, err := findECH(cfg, args[0])
	if err != nil {
		return cmdECHShowOrphaned(store, args[0])
	}
	now := time.Now()
	meta, metaErr := loadECHMetaSoft(store, e.Name)
	d := ech.Evaluate(e, store, now)

	fmt.Printf("ech:          %s\n", e.Name)
	fmt.Printf("public name:  %s\n", e.PublicName)
	fmt.Printf("max name len: %d\n", e.MaxNameLength)
	fmt.Printf("kem:          %s\n", e.Key.KEM)
	if len(e.Key.CipherSuites) > 0 {
		suites := make([]string, len(e.Key.CipherSuites))
		for i, cs := range e.Key.CipherSuites {
			suites[i] = cs.KDF + "/" + cs.AEAD
		}
		fmt.Printf("cipher suite: %s\n", strings.Join(suites, ", "))
	}
	fmt.Printf("rotate every: %s\n", e.Rotate.Every)
	fmt.Printf("grace period: %s\n", e.Rotate.GracePeriod)
	fmt.Printf("status:       %s%s\n", echStatusLabel(d, metaErr), echStatusDetail(d))
	if metaErr != nil {
		fmt.Printf("metadata:     unreadable (%v)\n", metaErr)
	}
	fmt.Printf("rotate at:    %s\n", formatECHRotateAt(d))

	if meta != nil {
		fmt.Println("keys:")
		printedKey := false
		for _, slot := range []struct {
			label string
			rec   *storage.ECHKeyRecord
		}{
			{"active", meta.Active},
			{"staged", meta.Staged},
			{"retiring", meta.Retiring},
			{"standby", meta.Standby},
		} {
			if slot.rec == nil {
				continue
			}
			printedKey = true
			line := fmt.Sprintf("  %-10s %s (config_id=%d, kem=%s, created=%s",
				slot.label+":", slot.rec.ID, slot.rec.ConfigID, slot.rec.KEM, formatInstant(slot.rec.CreatedAt))
			if !slot.rec.PublishedAt.IsZero() {
				line += ", published=" + formatInstant(slot.rec.PublishedAt)
			}
			if !slot.rec.RetireAfter.IsZero() {
				line += ", retire_after=" + formatInstant(slot.rec.RetireAfter)
			}
			line += ")"
			fmt.Println(line)
		}
		if !printedKey {
			fmt.Println("  none")
		}
		if meta.Active != nil && meta.Active.ConfigListB64 != "" {
			fmt.Printf("echconfig:    %s\n", meta.Active.ConfigListB64)
		}
	}

	ep := store.ECHPaths(e.Name)
	fmt.Println("canonical:")
	fmt.Printf("  dir:        %s\n", ep.Dir)
	fmt.Printf("  keys:       %s\n", ep.KeysDir)
	fmt.Printf("  meta:       %s\n", ep.Meta)

	fmt.Println("dns:")
	if len(e.DNS) == 0 {
		fmt.Println("  none")
	} else {
		metaDNSByTarget := map[string]storage.ECHDNSMeta{}
		if meta != nil {
			for _, dm := range meta.DNS {
				metaDNSByTarget[dm.Target] = dm
			}
		}
		for _, dt := range e.DNS {
			ttlStr := "preserve"
			if dt.TTL > 0 {
				ttlStr = fmt.Sprintf("%ds", dt.TTL)
			}
			fmt.Printf("  %s: provider=%s mode=%s type=%s ttl=%s\n",
				dt.Name, dt.Provider, dt.Mode, dt.RecordType(), ttlStr)
			fmt.Printf("    owners:    %s\n", strings.Join(dt.Owners(), " "))
			if dm, ok := metaDNSByTarget[dt.Name]; ok && len(dm.Published) > 0 {
				fmt.Printf("    published: %d record(s) at %s\n", len(dm.Published), formatInstant(dm.PublishedAt))
			} else {
				fmt.Printf("    published: not published yet\n")
			}
		}
	}

	fmt.Println("deploy:")
	if len(e.Deploys) == 0 {
		fmt.Println("  none")
	} else {
		details := deployStatusByKey(echDeployStatuses(e, store, meta))
		for _, dep := range e.Deploys {
			for _, host := range deploy.ECHHosts(dep) {
				if host == "" {
					fmt.Printf("  %s:\n", dep.Name)
				} else {
					fmt.Printf("  %s@%s:\n", dep.Name, host)
				}
				for _, it := range echDeployItems(dep) {
					printDeployPathStatus(it.kind, it.path, details[deployStatusKey(dep.Name, host, it.kind, it.path)])
				}
				if dep.Before != "" {
					fmt.Printf("    before:    %s\n", dep.Before)
				}
				if dep.After != "" {
					fmt.Printf("    after:     %s\n", dep.After)
				}
			}
		}
	}
	if len(e.Reloads) > 0 {
		fmt.Println("reload:")
		for _, cmd := range e.Reloads {
			fmt.Printf("  %s\n", cmd)
		}
	}
	return 0
}

func cmdECHShowOrphaned(store *storage.Store, name string) int {
	meta, err := loadECHMetaSoft(store, name)
	if meta == nil {
		if err == nil {
			fmt.Fprintf(os.Stderr, "gibcert: ech %q not found in config or storage\n", name)
		} else {
			fmt.Fprintf(os.Stderr, "gibcert: ech %q: %v\n", name, err)
		}
		return 1
	}
	fmt.Printf("ech:          %s  (not in config)\n", name)
	if meta.Active != nil {
		fmt.Printf("public name:  %s\n", meta.Active.PublicName)
		fmt.Printf("kem:          %s\n", meta.Active.KEM)
		fmt.Printf("active key:   %s (config_id=%d)\n", meta.Active.ID, meta.Active.ConfigID)
	}
	ep := store.ECHPaths(name)
	fmt.Println("canonical:")
	fmt.Printf("  dir:        %s\n", ep.Dir)
	fmt.Printf("  meta:       %s\n", ep.Meta)
	return 0
}

func cmdECHReconcile(p *paths.Paths, args []string) int {
	fs := flag.NewFlagSet("ech reconcile", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, "usage: gibcert ech reconcile [--no-deploy] (--all | <name>...)") }
	all := false
	noDeploy := false
	fs.BoolVar(&all, "all", false, "reconcile every configured ech block")
	fs.BoolVar(&noDeploy, "no-deploy", false, "stage keys and reconcile DNS without deploying or reloading")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	names := fs.Args()
	if all == (len(names) > 0) {
		fs.Usage()
		return 2
	}
	for _, name := range names {
		if err := validateECHArg(name); err != nil {
			logError(err)
			return 2
		}
	}
	cfg, err := loadCfg(p)
	if err != nil {
		logError(err)
		return 1
	}
	echs, err := selectECHs(cfg, all, names)
	if err != nil {
		logError(err)
		return 1
	}
	if len(echs) == 0 {
		fmt.Println("no ech blocks configured")
		return 0
	}
	store := newStore(p)
	if err := store.Init(); err != nil {
		logError(err)
		return 1
	}
	lk, err := lock.Acquire(store.LockPath(), 5*time.Second)
	if err != nil {
		logError(err)
		return 1
	}
	defer lk.Release()
	if !noDeploy {
		if err := store.InitDeployState(); err != nil {
			logError(err)
			return 1
		}
		dlk, err := lock.Acquire(store.DeployLockPath(), 5*time.Second)
		if err != nil {
			logError(err)
			return 1
		}
		defer dlk.Release()
	}

	reloads := newReloadQueue()
	var reconciled, failed int
	for _, e := range echs {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		res, err := reconcileConfiguredECH(ctx, cfg, store, e, echReconcileCLIOpts{
			out:      os.Stdout,
			verbose:  true,
			noDeploy: noDeploy,
			reloads:  reloads,
		})
		cancel()
		if err != nil {
			logError(fmt.Errorf("ech %s: %w", e.Name, withRemoteHint(err)))
			failed++
			continue
		}
		printECHReconcileSummary(os.Stdout, e.Name, res, true)
		reconciled++
	}
	if !noDeploy {
		if errs := reloads.flush(true); len(errs) > 0 {
			failed += len(errs)
		}
	}
	if all || len(echs) > 1 {
		fmt.Printf("ech reconcile: %d reconciled, %d failed\n", reconciled, failed)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func cmdECHRotate(p *paths.Paths, args []string) int {
	fs := flag.NewFlagSet("ech rotate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, "usage: gibcert ech rotate [--force] [--purge-retiring] <name>") }
	force := false
	purgeRetiring := false
	fs.BoolVar(&force, "force", false, "discard any pending staged key and force a fresh rotation")
	fs.BoolVar(&purgeRetiring, "purge-retiring", false, "immediately drop previous and retiring keys (for key compromise)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	name := fs.Arg(0)
	if err := validateECHArg(name); err != nil {
		logError(err)
		return 2
	}
	cfg, err := loadCfg(p)
	if err != nil {
		logError(err)
		return 1
	}
	e, err := findECH(cfg, name)
	if err != nil {
		logError(err)
		return 1
	}
	store := newStore(p)
	if err := store.Init(); err != nil {
		logError(err)
		return 1
	}
	lk, err := lock.Acquire(store.LockPath(), 5*time.Second)
	if err != nil {
		logError(err)
		return 1
	}
	defer lk.Release()
	if err := store.InitDeployState(); err != nil {
		logError(err)
		return 1
	}
	dlk, err := lock.Acquire(store.DeployLockPath(), 5*time.Second)
	if err != nil {
		logError(err)
		return 1
	}
	defer dlk.Release()

	if !force {
		if meta, err := store.LoadECHMeta(e.Name); err == nil && meta.Staged != nil {
			logError(fmt.Errorf("ech %q already has a staged rollout in progress (run `gibcert ech reconcile %s` to finish it, or pass --force to replace the staged key)", e.Name, e.Name))
			return 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	reloads := newReloadQueue()
	res, err := reconcileConfiguredECH(ctx, cfg, store, e, echReconcileCLIOpts{
		out:           os.Stdout,
		verbose:       true,
		forceRotate:   true,
		purgeRetiring: purgeRetiring,
		reloads:       reloads,
	})
	if err != nil {
		reloads.flush(true)
		logError(fmt.Errorf("ech %s: %w", e.Name, withRemoteHint(err)))
		return 1
	}
	if errs := reloads.flush(true); len(errs) > 0 {
		return 1
	}
	printECHReconcileSummary(os.Stdout, e.Name, res, true)
	return 0
}

func cmdECHDeploy(p *paths.Paths, args []string) int {
	fs := flag.NewFlagSet("ech deploy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gibcert ech deploy [--all] [--host NAME] [--recheck] [--verbose] [<name>]")
	}
	all := false
	hostName := ""
	recheck := false
	verbose := false
	fs.BoolVar(&all, "all", false, "deploy all configured ech blocks")
	fs.StringVar(&hostName, "host", "", "only deploy to targets installed on this host")
	fs.BoolVar(&recheck, "recheck", false, "with --all, contact every remote host even when records are current")
	fs.BoolVar(&verbose, "verbose", false, "print up-to-date targets and reload commands")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if all == (fs.NArg() > 0) || fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	if !all {
		if err := validateECHArg(fs.Arg(0)); err != nil {
			logError(err)
			return 2
		}
	}
	cfg, err := loadCfg(p)
	if err != nil {
		logError(err)
		return 1
	}
	if hostName != "" && cfg.FindHost(hostName) == nil {
		logError(fmt.Errorf("unknown host %q", hostName))
		return 1
	}

	store := newStore(p)
	if err := store.InitDeployState(); err != nil {
		logError(err)
		return 1
	}
	lk, err := lock.Acquire(store.DeployLockPath(), 5*time.Second)
	if err != nil {
		logError(err)
		return 1
	}
	defer lk.Release()

	if !all {
		e, err := findECH(cfg, fs.Arg(0))
		if err != nil {
			logError(err)
			return 1
		}
		opts := append(deployOptions(cfg), deploy.RecheckRemote())
		if hostName != "" {
			if !echInstallsOnHost(e, hostName) {
				logError(fmt.Errorf("ech %q: no deploy target installs on host %q", e.Name, hostName))
				return 1
			}
			opts = append(opts, deploy.OnlyHost(hostName))
		}
		meta, err := store.LoadECHMeta(e.Name)
		if errors.Is(err, os.ErrNotExist) {
			logError(fmt.Errorf("ech %q has no stored ECH keys (run `gibcert apply` or `gibcert ech reconcile %s` first)", e.Name, e.Name))
			return 1
		}
		if err != nil {
			logError(err)
			return 1
		}
		mat, err := ech.BuildDeployMaterial(e, store, meta, ech.BuildMaterialOptions{})
		if err != nil {
			logError(fmt.Errorf("ech %q: %w", e.Name, err))
			return 1
		}
		results, err := deploy.DeployECH(e, store, mat, os.Stdout, opts...)
		printDeployResults(results, true)
		if err != nil {
			logError(withRemoteHint(err))
			return 1
		}
		if hostName == "" && anyChanged(results) && len(e.Reloads) > 0 {
			reloads := newReloadQueue()
			reloads.addECH(e)
			if errs := reloads.flush(true); len(errs) > 0 {
				return 1
			}
		}
		return 0
	}

	reloads := newReloadQueue()
	matched, errs := deployAllECHs(cfg, store, hostName, recheck, verbose, reloads, os.Stdout)
	if hostName != "" && matched == 0 {
		logError(fmt.Errorf("no ech deploy target installs on host %q", hostName))
		return 1
	}
	if hostName == "" {
		errs = append(errs, reloads.flush(verbose)...)
	}
	if len(errs) > 0 {
		return 1
	}
	return 0
}

func deployAllECHs(cfg *config.Config, store *storage.Store, hostName string, recheck, verbose bool, reloads *reloadQueue, out io.Writer) (int, []error) {
	baseOpts := deployOptions(cfg)
	if recheck {
		baseOpts = append(baseOpts, deploy.RecheckRemote())
	}
	if hostName != "" {
		baseOpts = append(baseOpts, deploy.OnlyHost(hostName))
	}
	var errs []error
	matched := 0
	for _, e := range cfg.ECHs {
		if len(e.Deploys) == 0 {
			continue
		}
		if hostName != "" && !echInstallsOnHost(e, hostName) {
			continue
		}
		matched++
		meta, err := store.LoadECHMeta(e.Name)
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("ech %q has no stored ECH keys (run `gibcert apply` or `gibcert ech reconcile %s` first)", e.Name, e.Name)
			errs = append(errs, err)
			logError(err)
			continue
		}
		if err != nil {
			err = fmt.Errorf("ech %s: %w", e.Name, err)
			errs = append(errs, err)
			logError(err)
			continue
		}
		mat, err := ech.BuildDeployMaterial(e, store, meta, ech.BuildMaterialOptions{})
		if err != nil {
			err = fmt.Errorf("ech %s: %w", e.Name, err)
			errs = append(errs, err)
			logError(err)
			continue
		}
		results, err := deploy.DeployECH(e, store, mat, out, baseOpts...)
		printDeployResults(results, verbose)
		if hostName == "" && anyChanged(results) && reloads != nil {
			reloads.addECH(e)
		}
		if err != nil {
			err = fmt.Errorf("ech %s: deploy: %w", e.Name, withRemoteHint(err))
			errs = append(errs, err)
			logError(err)
		}
	}
	return matched, errs
}

func cmdECHExport(p *paths.Paths, args []string) int {
	fs := flag.NewFlagSet("ech export", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, "usage: gibcert ech export [--format b64|pem|raw|rdata] <name>") }
	format := "b64"
	fs.StringVar(&format, "format", format, "output format: b64, pem, raw, or rdata")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	format = strings.ToLower(format)
	switch format {
	case "b64", "pem", "raw", "rdata":
	default:
		fmt.Fprintf(os.Stderr, "gibcert ech export: unknown format %q (supported: b64, pem, raw, rdata)\n", format)
		return 2
	}
	name := fs.Arg(0)
	if err := validateECHArg(name); err != nil {
		logError(err)
		return 2
	}
	cfg, err := loadCfg(p)
	if err != nil {
		logError(err)
		return 1
	}
	e, err := findECH(cfg, name)
	if err != nil {
		logError(err)
		return 1
	}
	store := newStore(p)
	kp, _, err := ech.LoadActiveKeyPair(store, e.Name)
	if err != nil {
		logError(err)
		return 1
	}
	cfgList, err := kp.ConfigList()
	if err != nil {
		logError(err)
		return 1
	}
	var out []byte
	switch format {
	case "b64":
		out = []byte(base64.StdEncoding.EncodeToString(cfgList) + "\n")
	case "rdata":
		out = []byte("ech=" + base64.StdEncoding.EncodeToString(cfgList) + "\n")
	case "pem":
		out, err = ech.MarshalConfigPEM(cfgList)
		if err != nil {
			logError(err)
			return 1
		}
	case "raw":
		out = cfgList
	}
	if _, err := os.Stdout.Write(out); err != nil {
		logError(err)
		return 1
	}
	return 0
}

func selectECHs(cfg *config.Config, all bool, names []string) ([]*config.ECH, error) {
	if all {
		return append([]*config.ECH(nil), cfg.ECHs...), nil
	}
	seen := map[string]bool{}
	var out []*config.ECH
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		e, err := findECH(cfg, name)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

type echReconcileCLIOpts struct {
	out           io.Writer
	verbose       bool
	showUpToDate  bool
	forceRotate   bool
	purgeRetiring bool
	noDeploy      bool
	reloads       *reloadQueue
}

// reconcileConfiguredECH reconciles one ECH block and ensures any configured
// top-level reload commands run after deployment and before DNS publication
// when a staged key is about to be advertised.
func reconcileConfiguredECH(ctx context.Context, cfg *config.Config, store *storage.Store, e *config.ECH, opts echReconcileCLIOpts) (ech.ReconcileResult, error) {
	out := opts.out
	if out == nil {
		out = io.Discard
	}
	attemptedBeforeDNS := false
	ropts := ech.ReconcileOptions{
		Out:           out,
		ForceRotate:   opts.forceRotate,
		PurgeRetiring: opts.purgeRetiring,
		NoDeploy:      opts.noDeploy,
		DeployOpts:    deployOptions(cfg),
	}
	if !opts.noDeploy && opts.reloads != nil && len(e.Reloads) > 0 {
		ropts.AfterDeploy = func(_ context.Context, _ ech.ReconcileResult) error {
			attemptedBeforeDNS = true
			opts.reloads.addECH(e)
			if errs := opts.reloads.flushSubset(e.Reloads, opts.verbose); len(errs) > 0 {
				return errors.Join(errs...)
			}
			return nil
		}
	}
	res, err := ech.Reconcile(ctx, cfg, store, e, ropts)
	if len(res.DeployResults) > 0 {
		printDeployResults(res.DeployResults, opts.showUpToDate)
	}
	if !opts.noDeploy && res.DeployChanged && opts.reloads != nil && !attemptedBeforeDNS {
		opts.reloads.addECH(e)
	}
	return res, err
}

func printECHReconcileSummary(w io.Writer, name string, res ech.ReconcileResult, showUpToDate bool) {
	var parts []string
	if res.Bootstrapped {
		parts = append(parts, "bootstrapped")
	}
	if res.Rotated {
		parts = append(parts, "rotated")
	}
	if res.PurgedKey {
		parts = append(parts, "purged retiring key")
	}
	if res.DNSPublished {
		parts = append(parts, "dns updated")
	}
	if len(parts) == 0 {
		if res.DeployChanged {
			parts = append(parts, "deployed")
		} else if showUpToDate {
			parts = append(parts, "up to date")
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, "ech %s: %s\n", name, strings.Join(parts, ", "))
	}
}

func echStatusLabel(d ech.Decision, metaErr error) string {
	if metaErr != nil {
		return "meta-error"
	}
	switch {
	case d.Bootstrap:
		return "missing"
	case d.PendingStage:
		return "pending"
	case d.Rotate:
		return "due"
	case d.PurgeRetire:
		return "purge"
	case d.DNSReconcile:
		return "dns-due"
	default:
		return "ok"
	}
}

func echStatusDetail(d ech.Decision) string {
	switch {
	case d.MetaError != nil:
		return " (metadata unreadable)"
	case d.Bootstrap || d.Rotate:
		if d.RotateReason != "" {
			return " (" + d.RotateReason + ")"
		}
	case d.PendingStage:
		return " (staged rollout incomplete)"
	case d.PurgeRetire:
		return " (retiring key grace period elapsed)"
	case d.DNSReconcile && d.DNSReason != "":
		return " (" + d.DNSReason + ")"
	}
	return ""
}

func formatECHRotateAt(d ech.Decision) string {
	if d.Bootstrap || d.Rotate {
		return "now"
	}
	return formatInstant(d.NextRotateAt)
}

type echDeployItem struct {
	kind string
	path string
}

func echDeployItems(d *config.ECHDeploy) []echDeployItem {
	var items []echDeployItem
	for _, it := range []echDeployItem{
		{"ech-current", d.Current},
		{"ech-previous", d.Previous},
		{"ech-config", d.Config},
		{"ech-config-pem", d.ConfigPEM},
		{"ech-config-b64", d.ConfigB64},
		{"ech-json", d.JSON},
	} {
		if it.path != "" {
			items = append(items, it)
		}
	}
	return items
}

func echDeployStatuses(e *config.ECH, store *storage.Store, meta *storage.ECHMeta) []deployPathStatus {
	var mat deploy.ECHMaterial
	var matErr error
	if meta == nil {
		matErr = os.ErrNotExist
	} else {
		mat, matErr = ech.BuildDeployMaterial(e, store, meta, ech.BuildMaterialOptions{AllowMissingStandby: true})
	}
	expected := map[string][]byte{
		"ech-current":    mat.Current,
		"ech-previous":   mat.Previous,
		"ech-config":     mat.Config,
		"ech-config-pem": mat.ConfigPEM,
		"ech-config-b64": mat.ConfigB64,
		"ech-json":       mat.JSON,
	}

	deployState, _ := store.LoadECHDeployState(e.Name)
	var statuses []deployPathStatus
	for _, d := range e.Deploys {
		items := echDeployItems(d)
		for _, host := range deploy.ECHHosts(d) {
			for _, it := range items {
				st := deployPathStatus{
					Target: d.Name,
					Host:   host,
					Kind:   it.kind,
					Path:   it.path,
					Status: "unknown",
				}
				rec := findDeployRecord(deployState, d.Name, host, it.kind, it.path)
				if rec != nil {
					st.At = rec.At
				}
				src := expected[it.kind]
				if host != "" {
					statuses = append(statuses, remoteECHDeployStatus(st, rec, findDeployFailure(deployState, d.Name, host), src, matErr))
					continue
				}
				if matErr != nil || len(src) == 0 {
					st.Status = "no-source"
					if matErr != nil {
						st.Detail = matErr.Error()
					}
					statuses = append(statuses, st)
					continue
				}
				dst, err := os.ReadFile(it.path)
				if errors.Is(err, os.ErrNotExist) {
					if st.At.IsZero() {
						st.Status = "never"
					} else {
						st.Status = "missing"
					}
					statuses = append(statuses, st)
					continue
				}
				if err != nil {
					st.Status = "error"
					st.Detail = err.Error()
					statuses = append(statuses, st)
					continue
				}
				if storage.SHA256Hex(dst) == storage.SHA256Hex(src) {
					st.Status = "ok"
				} else {
					st.Status = "stale"
				}
				statuses = append(statuses, st)
			}
		}
	}
	return statuses
}

func remoteECHDeployStatus(st deployPathStatus, rec *storage.CertDeployMeta, failure *storage.CertDeployFailure, src []byte, matErr error) deployPathStatus {
	if failure != nil {
		st.Status = "failed"
		st.Detail = fmt.Sprintf("since %s: %s", formatInstant(failure.Since), failure.Error)
		return st
	}
	if matErr != nil || len(src) == 0 {
		st.Status = "no-source"
		if matErr != nil {
			st.Detail = matErr.Error()
		}
		return st
	}
	if rec == nil {
		st.Status = "never"
		return st
	}
	if rec.SHA256 == storage.SHA256Hex(src) {
		st.Status = "ok"
	} else {
		st.Status = "stale"
	}
	if len(rec.SHA256) >= 12 {
		st.Detail = "sha256 " + rec.SHA256[:12]
	}
	return st
}

func echDeploySummary(e *config.ECH, store *storage.Store, meta *storage.ECHMeta) string {
	if len(e.Deploys) == 0 {
		return "-"
	}
	statuses := echDeployStatuses(e, store, meta)
	if len(statuses) == 0 {
		return "-"
	}
	counts := map[string]int{}
	for _, st := range statuses {
		counts[st.Status]++
	}
	total := len(statuses)
	switch {
	case counts["error"] > 0:
		return "error"
	case counts["failed"] > 0:
		return "failed"
	case counts["ok"] == total:
		return "ok"
	case counts["no-source"] == total:
		return "-"
	case counts["never"] == total:
		return "never"
	case counts["missing"]+counts["never"] == total:
		return "missing"
	case counts["stale"] == total:
		return "stale"
	default:
		return "partial"
	}
}
