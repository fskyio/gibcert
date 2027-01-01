# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Overhauled `gibcert import` with ACME account key import across Certbot (JWK),
  acme.sh, dehydrated, lego, Caddy/CertMagic, uacme, and explicit account key
  files (`gibcert import account`, PEM or JWK).
- Added client layout auto-detection (`gibcert import [flags] <path>`),
  category/item filtering (`--accounts`, `--certs`, `--only`, `--except`,
  `--map`), opt-in CA account verification (`--verify`, `onlyReturnExisting`),
  starter config generation (`--print-config`), and `gibcert account list` /
  `gibcert account show`.
- Certificates can cover zones at different DNS providers. `provider` in
  `challenge dns-01`, `challenge dns-persist-01`, and `tlsa` blocks is now
  repeatable and accepts the domains each provider serves, for example
  `provider desec example.net`. The longest matching domain wins, and a
  `provider` without domains is the default. Existing configurations with a
  single `provider` work unchanged.
- Nix flake modules for NixOS (`services.gibcert` and
  `services.gibcert-receive`), Home Manager, and nix-darwin, plus a config
  library (`lib.mkConfigFile`) that validates the generated `gibcert.scfg` at
  build time. The flake also provides a standalone `gibcert-receive` package.
  See `docs/nix.md`.
- `gibcert check --no-preflight` validates the config without checking the host
  (root ownership, webroot writability, `.onion` key files), for build sandboxes
  and CI.
- `rfc2136`/`nsupdate` providers accept a TSIG key file from a
  `systemd-credential` secret.
- Landmark-relative Merkle Tree Certificates. `gibcert renew` fetches them once
  the CA has them, without delaying the standalone certificate. The new deploy
  directive `credential-list` installs both forms with their trust anchor
  properties in one file, for TLS servers that support trust anchor IDs. Remote
  hosts need an updated `gibcert-receive` to use it.
- `gibcert revoke --cert-key` signs the request with the certificate key instead
  of the ACME account, for certificates whose account is lost, deactivated, or
  unknown, such as imported ones. `--ca` or `--directory` names the CA if it is
  not recorded. The replacement always gets a new key, because CAs may block the
  old one.

### Changed
- `gibcert import <client> <path>` now imports both ACME accounts and
  certificates by default (use `--accounts` or `--certs` to select one), drops
  the legacy pre-subcommand flag order (`gibcert import --dry-run acme.sh ...`),
  errors on unmatched `--only`/`--except`/`--map` filters, and keeps `--dry-run`
  strictly read-only on `--state-dir`. `--name` counts accounts too, so add
  `--certs` to name the only certificate of a client directory. `gibcert import`
  now reads the config file if there is one and fails if it is invalid.
- `LoadOrRegister` tries a read-only `GetAccount` (`onlyReturnExisting`) before
  `NewAccount` when an existing account key has no cached account URL (preserving
  already-registered EAB accounts), and `gibcert plan` reports missing account
  URLs as `lookup`.
- Listing `provider` twice without domains in the same `challenge` or `tlsa`
  block is now an error. Previously the last one silently won.
- An invalid `listen` address is now a config error for every command, not only
  for `gibcert check`.
- Stale TLSA records are removed through the provider that published them. If
  that provider is no longer configured and the record cannot be removed,
  gibcert logs a warning with the record to delete by hand and stops tracking
  it, instead of retrying on every run.
- Changing the ACME `profile` of a certificate or its CA, or `valid-for` with a
  local CA, now replaces a valid certificate on the next `apply` or `renew`.
  Changing `preferred-chain` stores another chain for the same certificate,
  without a new order. Previously `plan` did not show these changes and they
  waited for the next renewal. Certificates that were imported, or issued before
  this version, still wait for it, so upgrading does not replace them. See "What
  a configuration change does" in `docs/configuration.md`.

### Deprecated
- The built-in `buypass` CA profile. Buypass stopped issuing certificates in
  October 2025. Configs that name it still load and old state can still be
  imported and inspected, but gibcert no longer contacts it for issuance:
  `gibcert check` warns, and issuance fails with an explanation or moves on to
  the next `failover` issuer. See "Built-in CA Profiles" in
  `docs/configuration.md` for how to migrate.

### Fixed
- An interrupted `gibcert account rotate-key` no longer loses the account. The
  new key was deleted after any error, even if the CA had already switched to
  it, and running the command again overwrote it. It is now kept in
  `account.key.next` until the CA accepts it. Commands that use the account
  check for acceptance, and `rotate-key` retries with the same staged key.
- An interrupted issuance or import can no longer leave a new key next to an old
  certificate chain, which the next run then deployed. All stored files of a
  certificate are now committed together: a failure before the commit keeps the
  previous files, and the next run finishes one after it without issuing again.
  Deployment refuses files that do not belong together, and `renew` replaces a
  certificate that earlier versions left in that state.
- A certificate is no longer requested from the next `failover` issuer when the
  CA issued it but storing it failed.
- A local CA whose key does not match its certificate is replaced instead of
  signing certificates that no client can verify.
- When a local CA is replaced, all certificates it signed are signed again.
  Previously only the first one was, and the others kept a chain that the new CA
  certificate does not verify.
- Revoked certificates are no longer treated as valid. `deploy`, `apply`, and
  `renew` refuse to install one, and it stays due until `renew` or `apply` has
  replaced it, also if the replacement of `gibcert revoke --reissue` failed.
  After `key-compromise` the replacement never reuses the old key. To retire a
  revoked certificate instead, remove it from the config.
- `gibcert revoke` records a certificate that the CA reports as already revoked,
  instead of failing and leaving it marked as valid.
- State files are flushed to disk before they replace the previous version, so a
  power loss cannot leave an empty key or metadata file.
- Renewals no longer fail when the CA rejects the ARI `replaces` hint as
  `malformed` or `unauthorized`. gibcert now retries the order without the hint,
  as it already did for `alreadyReplaced`. Boulder, the CA software of Let's
  Encrypt, rejects the hint this way for Merkle Tree Certificates.
- Merkle Tree Certificate chains that include the CA certificate are no longer
  rejected with `certificate 2 has unhandled critical extensions`.

## [0.3.0] - 2026-12-07

Stable `0.3.0` release incorporating everything introduced in `0.3.0-rc.1` and
`0.3.0-rc.2` (see those entries below for full details of ACME profiles,
failover, `dns-persist-01`, RFC 9799 `.onion` support, declarative ECH,
`gibcert prune`, standalone `gibcert-receive`, and two-phase privilege-separated
deploys), plus post-quantum ML-DSA/ML-KEM support, Go 1.27+ support, stronger
default key parameters (`p384` / RSA `3072`), an updated vendored ACME client,
and the security and reliability fixes below.

Upgrading from `0.2.x` or `0.3.0-rc.2`: deploy `mode` values are now parsed
strictly as octal (leading `0` is optional, e.g. `0640` and `640` are both
octal; non-octal digits are rejected), and certificates without an explicit
`key` block default to ECDSA `p384` (set `key { curve p256 }` to stay on
P-256).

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
- Rebased the vendored ACME protocol client (`internal/acme/`) onto
  `github.com/mholt/acmez` `v3.1.7` (picking up nonce deduplication on
  `newNonce`, rejected-ARI-window error handling, unavailable alternate chain
  tolerance, `RevokeCertificate` nil-key defaulting, and `dns-persist-01`
  helpers), plus local fixes preserving `Account.Location` on account updates,
  bounding HTTP response body reads, and avoiding redundant ARI fetches across
  alternate chains and `rel="up"` issuers.

### Fixed
- Prevented a `gibcert-receive --allow-dir` symlink escape via uncleaned `..`
  path segments, and normalized target paths in `deployapply` before touching
  the filesystem.
- Parsed deploy `mode` values strictly as octal so values without a leading `0`
  (such as `mode 400`) can no longer silently parse as decimal.
- Validated HTTP-01 challenge tokens against RFC 8555 section 8.1 and refused
  symlink targets when writing webroot challenge files.
- Propagated `ca.proxy` when rotating implicit `ca:<name>` ACME account keys.
- Persisted ECH `--purge-retiring` emergency rotation intent in `ECHMeta` so
  a retry after a failed deploy or DNS update cannot re-deploy the compromised
  key.
- Included `LICENSE` and `NOTICE` in release tarballs and Debian packages,
  packaged all example configs into `.deb`, and added `openssh-client` to
  `.deb` `Suggests`.
- Restricted `PrunePrivateKeyArchives` to timestamped archive filenames so
  staged `privkey-next.pem` TLSA rollover keys are never deleted.
- Checked `KeyMatchesSpec` in `pickTLSAKey` so key-algorithm drift does not
  promote a stale staged next key.
- Saved `meta.json` before post-issuance TLSA reconciliation and stopped CA
  failover from re-issuing a duplicate certificate when only TLSA publication
  fails; avoided aborting `apply` before failover when a primary CA is down.
- Fixed `refreshARI` to query the issuing CA recorded in `meta.json` (handling
  failover-issued certificates), avoid registering accounts, and lock
  `meta.json` updates.
- Fixed two-phase privilege-separated ECH rollovers by writing non-secret
  deploy state files with mode `0644`, and updated `gibcert prune` to read
  separate deploy state files for left-behind deployment warnings.
- Ran `reload` hooks on single-certificate `gibcert deploy <cert>` and
  `gibcert revoke --reissue` (acquiring `deploy.lock` on `--reissue`).
- Supported PKCS#1 RSA keys and multi-block OpenSSL EC PEM files in
  `storage.ReadKey`, `deploy.KeyPEMToDER`, and `importer`, normalized imported
  keys to PKCS#8 and leaf `cert.pem` to leaf-only PEM, fixed `lego` duplicate
  intermediate chains, fixed `dehydrated`'s `google-test` directory URL, and
  stopped `import --dry-run` from creating state directories.
- Made `DNSChecker` tolerate unreachable IPv4/IPv6 families on single-stack
  hosts against dual-stack authoritative nameservers, rooted DNS lookups to
  avoid search-domain expansion, added RFC 8738 reverse-DNS SNI support to
  `TLSALPN01Standalone`, fixed standalone helper shutdown deadlock, fixed SVCB
  ALPN backslash escaping, stopped double-prefixing `dns-persist-01`
  `alias-fqdn`, and fixed PowerDNS case-insensitive zone matching and TTL
  preservation on removals.
- Fixed ECH DNS stale replace-mode cleanup when switching `replace` to `patch`,
  stopped infinite ECH DNS reconcile loops on provider-clamped TTLs, aligned
  `plan --no-deploy` and newly-added `previous` ECH deploys with `apply`/`renew`,
  and detected TLSA parameter/TTL drift and pending stale record removals in
  `TLSAReconcileReason`.
- Fixed `localca.ensureCA` reusing intact CA keys when `ca.pem` is regenerated,
  guarded local leaf `CommonName` against >64-byte names, and enforced exact
  protocol version + SSH exit status checks in `internal/remote`.
- Fixed nil-logger fallback dropping error attributes, `gibcert check` ignoring
  extra arguments, `list`/`show` omitting `cert-der`/`key-der`, `show` printing
  global `webroot` on non-webroot certs, Zsh `--reason` completions, missing
  `--der` completion on `ca export`, and the `README.md` Quick Start config.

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

[unreleased]: https://gitfield.org/fsky/gibcert/compare/v0.3.0...HEAD
[0.3.0]: https://gitfield.org/fsky/gibcert/compare/v0.3.0-rc.2...v0.3.0
[0.3.0-rc.2]: https://gitfield.org/fsky/gibcert/compare/v0.3.0-rc.1...v0.3.0-rc.2
[0.3.0-rc.1]: https://gitfield.org/fsky/gibcert/compare/v0.2.1...v0.3.0-rc.1
[0.2.1]: https://gitfield.org/fsky/gibcert/compare/v0.2.0...v0.2.1
[0.2.0]: https://gitfield.org/fsky/gibcert/compare/v0.1.0...v0.2.0
[0.1.0]: https://gitfield.org/fsky/gibcert/releases/tag/v0.1.0
