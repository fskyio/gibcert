# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Post-quantum FIPS 204 ML-DSA key support (`mldsa44`, `mldsa65`, `mldsa87`)
  for certificate and local CA `key` blocks, PKCS#8 key storage, CSR signing,
  PEM import, and DANE TLSA SPKI hashing (using Go 1.27's `crypto/mldsa`
  standard library).
- Key-algorithm/size drift detection in `plan`, `apply`, `renew`, `list`, and
  `show`, with `key { reuse }` generating a fresh key when the configured key
  spec changes and TLSA-managed certificates pre-publishing and maturing a
  matching staged next key before rotating.
- Additional post-quantum and hybrid ECH HPKE KEMs: `mlkem768-p256`,
  `mlkem1024-p384`, `mlkem768`, and `mlkem1024` (JSON/config outputs).

### Changed
- Require Go 1.27+.
- Default ECDSA certificate and local CA keys to `p384` (was `p256`) and default
  RSA keys to `3072` bits (was `2048`), matching Let's Encrypt's pre-MTC
  recommendation. Existing certificates without an explicit `key` block will
  rotate to `p384` on the next `apply`/`renew` (TLSA-managed certificates
  pre-stage a `p384` next key first); set `curve p256` explicitly to stay on
  P-256.
- Include `hkdf-sha256/aes-256-gcm` first in the default ECH HPKE cipher suite
  list (ahead of `hkdf-sha256/aes-128-gcm` and `hkdf-sha256/chacha20-poly1305`).
- Set `KeyUsageKeyEncipherment` on local CA leaf certificates only for RSA keys
  (leaving `KeyUsageDigitalSignature` for signature-only ECDSA and ML-DSA keys).

## [0.3.0-rc.2] - 2026-12-06

Upgrading from 0.3.0-rc.1 with remote deploy hosts: install the standalone
`gibcert-receive` binary on each target host and update `authorized_keys`
forced commands (and any explicit `host.remote-command`) from `gibcert receive`
to `gibcert-receive`, optionally constraining paths and hooks with
`--allow-dir`, `--no-hooks`, or `--allow-hook`. Controller and receiver now
speak protocol version 3.

### Added
- `gibcert prune` removes local state the config no longer uses: orphan
  certificates that are expired, revoked, or unreadable (`--certs`, plus
  still-valid ones with `--include-valid`), orphaned ECH state (`--ech`),
  unused ACME accounts (`--accounts`), unused local CAs (`--cas`), and
  superseded account key archives (`--account-keys`). It prints every item with
  a reason, `--dry-run` previews without touching state, and `--except ID` keeps
  individual items. Accounts and CAs that a surviving certificate still needs
  are kept. Account removal is local only unless `--deactivate` is given.
  `--yes` requires naming at least one category.
- `gibcert account deactivate ACCOUNT` deactivates an ACME account at its CA and
  then deletes its local state. It refuses accounts the config or a stored
  certificate still needs, and keeps the local state unless the CA reports the
  account as deactivated. `gibcert prune --accounts --deactivate` does the same
  for every account it removes.
- Declarative TLS ECH (Encrypted Client Hello, RFC 9849 / RFC 9934) management
  via top-level `ech <name>` blocks, `gibcert ech {list,show,reconcile,rotate,deploy,export}`,
  and integration into `check`, `plan`, `apply`, `renew`, `host test`, and
  `prune --ech`. Supports `x25519`, `p256`, `p384`, and `mlkem768-x25519` KEMs,
  deploy-before-DNS rollover to local and remote targets (`.ech` PEM,
  raw/PEM/base64 `ECHConfigList`, and JSON), fresh unpublished standby keys
  when no retiring key is active, forward-secret deletion of expired retiring
  private keys, and DNS `HTTPS`/`SVCB` (RFC 9460) publication in `replace`
  (including AliasMode) or in-place `patch` mode.
- `gibdns/draft-02` exec DNS protocol support (`rrset.replace` and
  `rrset.batch`, with automatic fallback to `gibdns/draft-01`), plus
  `HTTPS`/`SVCB` support across the `exec`, `powerdns`, and `rfc2136`/`nsupdate`
  drivers.
- RFC 9799 ACME support for Tor v3 `.onion` hidden services:
  `challenge onion-csr-01` (including wildcards), `onion { hs-dir, secret-key, caa }`
  blocks on certificates and groups, constant-time expanded Ed25519 signing for
  Tor `hs_ed25519_secret_key` and PKCS#8 keys, optional in-band `onionCAA`
  finalization payloads, `proxy` routing (`http`, `https`, `socks5`, `socks5h`)
  on `ca` and `account` blocks, and preflight key-to-address checks plus RFC
  9799 section 8.9 privacy/CT advisories in `gibcert check`.
- Standalone zero-dependency `gibcert-receive` binary (and `gibcert-receive(1)`
  manpage) for remote deploy target hosts, with receiver-side policy flags for
  `authorized_keys` forced commands: `--allow-dir PATH` (repeatable, resolving
  parent symlinks to prevent traversal and symlink escapes), `--no-hooks`, and
  `--allow-hook COMMAND` (repeatable exact-match allowlist).
- Two-phase privilege-separated issuer/deployer workflow: `--deploy-state-dir`
  / `GIBCERT_DEPLOY_STATE_DIR` (default `<state-dir>/deploys`, with transparent
  read fallback from legacy `meta.json`) separates deploy tracking state and
  `deploy.lock` from canonical issuer state; `--no-deploy` on `plan`, `apply`,
  `renew`, and `ech reconcile` skips deploys and reloads while preserving ECH
  deploy-before-DNS ordering; `gibcert deploy` and `gibcert ech deploy` gain
  `--all`, `--recheck`, and `--verbose` and run against a read-only
  `--state-dir`.
- Static project website generator under `site/` (`make site`, `make site-test`).

### Changed
- **Breaking:** `host.remote-command` now defaults to `gibcert-receive` instead
  of `gibcert`, and the remote deploy wire protocol is bumped to version 3
  (adding ECH deploy kinds and digest-only dry-run checks). `gibcert host test`
  now sends only SHA-256 digests instead of raw private key material over SSH
  while still enforcing receiver policy and probing filesystem permissions.
- Scrub child process environments across all spawned helpers (`gibdns`,
  `nsupdate`, `ssh`, deploy/reload hooks, `secret` commands, and standalone
  listeners) so ambient credentials, `CREDENTIALS_DIRECTORY`, and `GIBCERT_*`
  variables do not leak across trust boundaries.
- Run standalone HTTP-01 and TLS-ALPN-01 challenge listeners inside an
  ephemeral isolated child process (`gibcert __standalone`) with a minimal
  environment and no loaded config, state, or private keys, and enforce
  explicit read/write/idle timeouts and header limits on HTTP-01.
- Create `accounts/` and `cas/` state directories with mode `0700`.
- Install `gibcert-receive` and `gibcert-receive(1)` in `make install`, release
  archives, and Debian packages, and include `ech-nginx.scfg` and
  `onion-csr-01.scfg` in Debian package examples.

### Removed
- **Breaking:** `gibcert receive` subcommand; replaced by the standalone
  `gibcert-receive` binary.

## [0.3.0-rc.1] - 2026-10-11

Upgrading from 0.2.x: run `gibcert check` with the new binary before replacing
the old one. This release rejects some configurations that 0.2.1 accepted (see
the **Breaking** entries), and a configuration error stops `renew` for every
certificate.

### Added
- `names` directive in the `tlsa` block to publish TLSA records under explicit
  (sub)domains instead of the certificate's names. Wildcard names and IP
  addresses are rejected.
- `tlsa reconcile` accepts several certificate names or `--all` to reconcile
  every certificate with a `tlsa` block in one run, continuing past individual
  failures and reporting a summary.
- Native remote deployment over SSH. A `deploy` block can list `host` names, and
  top-level `host` blocks define the machines. gibcert runs `gibcert receive`
  on each host through the system `ssh` binary with strict host key checking.
  `before`/`after` hooks of such a target run on the remote host and their
  output is printed with a `HOST: ` prefix; `reload` hooks stay local. See
  `docs/remote-deploy.md`.
- `gibcert host test [NAME...]` checks connectivity and does a dry run of every
  deploy target on each host, with setup hints for permission failures. The dry
  run creates no directories, writes no material, and runs no hooks.
- `gibcert receive`, an internal command run over ssh on the remote host. Once
  it has read a request it finishes or rolls back even if the connection drops.
- `gibcert deploy --host NAME` restricts a deploy to targets installed on that
  host. `gibcert deploy` always contacts the selected hosts, repairing files
  changed on them.
- `plan`, `list`, and `show` report remote targets per host
  (`deploy CERT/TARGET@HOST`) from deploy records, without checking the local
  filesystem or contacting the host; `plan` stays offline.
- Failed deploys on a remote host are recorded per target and host, shown by
  `show` (`FAILED since TIME: ERROR`) and `list` (`failed`), and cleared by a
  later success. Other hosts are still attempted. `renew` and `apply` contact a
  host only when it has a recorded failure, material it has not received, or a
  changed `owner`, `group`, or `mode`, so an offline host that is already
  current does not fail the run.

### Changed
- **Breaking:** a deploy `before` hook requires an `after` hook. `after` also
  runs with `GIBCERT_EVENT=rollback-deploy` to recover when the `before` hook
  ran and then failed or the installation was rolled back.
- **Breaking:** an explicit `mode` on a deploy target with `key` or `key-der`
  must not grant other access or execute permission (for example `0644`).
  `mode` applies to every file of the target, so move the key to its own target
  if certificates must stay world-readable.
- **Breaking:** deploy destinations must not collide with another output path
  of the configuration on the same host, including after path normalization.
- **Breaking:** a `tlsa` block on a certificate whose names are all IP
  addresses requires `tlsa names`. Default TLSA owners come from DNS names only.
- Inherited private-key modes lose other-access and execute bits and keep owner
  and group access (for example `0644` becomes `0640`), with a warning. On Unix,
  inherited key attributes must come from a trusted file: its directory must
  not be writable by group or other, and its owner must be the gibcert process
  user or the directory's owner. Otherwise defaults apply, with a warning,
  unless the attributes are explicitly configured.
- Deploy targets stage every file and attribute before hooks, replace each file
  atomically, and roll back earlier replacements on installation errors.
  Backups of replaced files are owner-only until a rollback restores them.
- A symbolic link at a deploy destination is replaced by a regular file without
  reading through it, even when the link target's content is current; rollback
  restores the link.
- `renew` reconciles the deploy targets of every certificate on each run, not
  only of due ones: it restores drifted files and retries failed `after` hooks
  from valid stored material, without reissuance or renewal jitter. A
  certificate that is not due still satisfies `requires` when only its deploy
  or TLSA reconciliation fails.
- `plan`, `apply`, and `renew` reconcile TLSA records for current certificates
  when the published owners differ from the configured `tlsa` names and ports,
  when no records were published yet, or when no published record covers the
  stored key, instead of waiting for the next renewal. Records left under owners
  that are no longer configured are removed. A failed reconciliation does not
  hold back deploying stored material unless records were published and none
  covers its key.
- TLSA publishing and stale-record removal send DNS changes in batches for the
  `powerdns` and `rfc2136`/`nsupdate` drivers: one `PATCH` per zone, or one
  nsupdate message when `zone` is set, instead of one request per record.
  `exec` providers still receive one patch per RRset member, since
  `gibdns/draft-01` has no multi-RRset operation.

### Fixed
- Deploys skip a chown that would not change the owner or group, so a user that
  already owns files through a setgid directory can deploy without privileges.
- Publish TLSA records for local CA certificates and rotate them to the
  pre-published next key on renewal; signing previously skipped TLSA and
  dropped its metadata.
- Lowercase TLSA owner names and compare them case-insensitively, so changing
  only the case of a name no longer removes the records just republished.
- Release Windows and Plan 9 lock ownership on process termination, allowing
  later commands to acquire the lock safely.
- Validate complete ACME certificate responses against the requested key, names,
  and validity before replacing canonical material or promoting staged keys.
  Every requested name must appear among the leaf's SANs; SANs added by the CA
  are accepted, and a `notBefore` up to 5 minutes ahead of the local clock is
  tolerated.
- Bound standalone TLS-ALPN handshake time and concurrency, and close accepted
  transports and drain workers when issuance shuts the listener down.
- Enforce dns-persist wildcard policy from the ACME authorization flag while
  retaining base-domain and alias lookups.
- Reissue certificates when their configured names or known configured issuer
  change, while preserving valid configured failover and imported certificates.
  SANs the CA added on its own do not trigger reissuance, and certificates
  issued through a failover issuer by 0.1.0 or 0.2.0 are recognized.
- Preserve destination UID/GID when replacing deployed files, including the
  unspecified attribute of an owner-only or group-only override.
- `plan` no longer announces an `after` hook for changes that only touch mode or
  ownership, which never run hooks.
- When an `after` hook fails after files were installed, the certificate's
  `reload` commands now run; they were lost even after the hook later succeeded.
- `renew` runs reload commands already queued for earlier certificates when it
  stops because the state lock is busy.
- Install both manual pages with `make install` and include them in release
  archives and, gzip-compressed, in Debian packages, which also ship the remote
  deploy example.
- Correct the systemd hardening guidance to document the shipped unit's umask
  behavior and actual sandboxing protections.

## [0.2.1] - 2026-10-02

### Fixed

- `apply` no longer prints a deploy target's "up to date" status for every
  unchanged certificate while another certificate has pending work or fails.
- ACME renewal no longer claims an imported certificate as an ARI replacement
  when the current account did not issue it.

## [0.2.0] - 2026-09-13

### Added

- Frozen [`gibdns/draft-01`](https://gitfield.org/gibdns/gibdns) exec-json
  binding for DNS exec providers, with shared-RRset-safe ACME TXT and
  persistent TLSA edits.

### Changed

- DNS exec providers now speak `gibdns/draft-01` over stdin/stdout JSON. There
  is no compatibility mode for the pre-v0.2 `DNSREC_*` environment protocol.
- The example systemd service no longer sets `UMask=0077`.
- Document official gibdns providers (Cloudflare, deSEC, Gcore) and how to
  install them with the exec driver.

### Removed

- Support for the `DNSREC_*` exec DNS protocol.
- Operation-specific exec provider fields (`present`, `cleanup`, `add-record`,
  and `remove-record`). Use a single `command` for every gibdns method.

## [0.1.0] - 2026-06-06

### Added

- ACME certificate issuance with HTTP-01, DNS-01, TLS-ALPN-01, and
  dns-persist-01 challenges.
- Built-in CA profiles: Let's Encrypt, ZeroSSL, Google Trust Services, Buypass,
  and SSL.com.
- Local CA support for private certificates.
- DNS-01 providers: manual, exec hook, RFC 2136/nsupdate, and PowerDNS.
- DNS alias mode for scoping API tokens to a delegated zone.
- Standalone HTTP-01 and TLS-ALPN-01 listeners.
- Atomic deployment of cert, chain, fullchain, and key files with mode
  enforcement.
- Deploy hooks for service reloads after changed material is installed.
- Plan mode showing pending account, certificate, deploy, and hook actions.
- ACME Renewal Information (ARI) support.
- ACME profiles support.
- ACME IP identifier support.
- dns-persist-01: accounturi, issuer-domain-names, wildcard policy, and
  persistUntil.
- Certificate failover: explicit CA/account fallbacks for issuance outages or
  profile gaps.
- Certificate dependencies.
- Renewal and deploy groups.
- Automatic TLSA record publication and rotation.
- Exec DNS protocol for generic persistent record edits (TLSA, ECH, and future
  DNS-managed material).

[unreleased]: https://gitfield.org/fsky/gibcert/compare/v0.3.0-rc.2...HEAD
[0.3.0-rc.2]: https://gitfield.org/fsky/gibcert/compare/v0.3.0-rc.1...v0.3.0-rc.2
[0.3.0-rc.1]: https://gitfield.org/fsky/gibcert/compare/v0.2.1...v0.3.0-rc.1
[0.2.1]: https://gitfield.org/fsky/gibcert/compare/v0.2.0...v0.2.1
[0.2.0]: https://gitfield.org/fsky/gibcert/compare/v0.1.0...v0.2.0
[0.1.0]: https://gitfield.org/fsky/gibcert/releases/tag/v0.1.0
