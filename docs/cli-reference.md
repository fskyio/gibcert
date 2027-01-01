# CLI Reference

## Synopsis

```text
gibcert [--config PATH] [--state-dir PATH] [--deploy-state-dir PATH] [--log-format FORMAT] [--syslog] <command> [args]
```

Global flags must appear before the command name.

## Global Flags

| Flag | Description |
| --- | --- |
| `--config PATH`, `-c PATH` | Path to the config file. Defaults to the platform config path. |
| `--state-dir PATH` | Path to the state directory. Defaults to the platform state path. |
| `--deploy-state-dir PATH` | Path to the deploy tracking state directory and deploy lock. Defaults to `<state-dir>/deploys`. Can also be set via `GIBCERT_DEPLOY_STATE_DIR`. |
| `--log-format FORMAT` | Log format. Supported values are `text` and `json`. Default is `text`. |
| `--syslog` | Also send logs to syslog. |

## Commands

### `gibcert help [command]`

Print global usage or command-specific usage.

### `gibcert version`

Print build version information.

### `gibcert completion <shell>`

Generate a shell completion script and write it to stdout. Supported shells are `bash`, `zsh`, and `fish`.

### `gibcert check [--no-preflight]`

Parse and validate the config, then run preflight checks for root-only ownership settings, HTTP-01 webroot writability, standalone listen address syntax, and Tor v3 `.onion` key-to-address verification (when `onion` is configured). Non-fatal warnings are logged when an `ech` block's `public-name` is not covered by any configured certificate, and for RFC 9799 section 8.9 `.onion` privacy and Certificate Transparency advisories (missing `proxy`, mixed `.onion`/clearnet SANs, email contact, or shared ACME accounts across distinct `.onion` services).

| Flag | Description |
| --- | --- |
| `--no-preflight` | Skip host-environment preflight checks (root ownership checks, HTTP-01 webroot writability, and reading `.onion` key files from disk). Syntax validation, cross-reference checks, listen address validation, and non-fatal advisories still run. Useful for build-time config validation in Nix, Guix, or CI sandboxes. |

Success output includes the number of configured accounts, providers, certificates, and (when configured) ECH blocks.

### `gibcert plan [--no-deploy]`

Show what `apply` would change. The plan can include:

- ACME account registration or update.
- Local CA creation or renewal.
- Certificate issuance, renewal, signing, or resigning.
- Deploy file creation, update, mode change, owner change, or group change (for both certificates and ECH blocks), unless `--no-deploy` is set.
- Deploy hooks that would run, unless `--no-deploy` is set.
- TLSA record reconciliation when published owners differ from the configured `tlsa` names and ports, no records were published yet, or no published record covers the stored key.
- ECH key bootstrap, rotation, staged rollout resumption, retiring-key purge, and `HTTPS`/`SVCB` DNS updates.
- Orphan certificate or ECH state that exists locally but is no longer configured.

| Flag | Description |
| --- | --- |
| `--no-deploy` | Omit deploy and hook actions (matching `apply --no-deploy`). |

`plan` works offline and does not connect to remote hosts. Remote targets are planned from gibcert's deploy records: nothing is shown for a host that holds the current material, `deploy CERT/TARGET@HOST: retry (... last attempt failed: ERROR)` for a target whose last attempt failed, `update (KIND update, ...)` plus hook lines when content is owed, and `update (KIND chmod MODE / chown USER / chgrp GROUP)` without hook lines for attribute-only changes. Files changed on a remote host outside gibcert are not detected; use `gibcert deploy` (or `gibcert ech deploy`) to repair them.

### `gibcert apply [--yes] [--no-deploy]`

Reconcile local state and deployed files with the config.

`apply` computes and prints a plan, asks for confirmation when ACME account, certificate, TLSA, or ECH DNS actions are required, issues or renews due certificates, selects another certificate chain if `preferred-chain` changed, reconciles TLSA records (see `renew`), deploys all configured certificate material (unless `--no-deploy` is set), and then reconciles configured `ech` blocks (deploying ECH material and reloading services before publishing ECH DNS records).

When a plan is nonempty, `apply` still reconciles every configured certificate; a failed renewal does not prevent unrelated certificates from being processed. It reports deploy targets only when their file content changed; unchanged targets are not listed. A failed deploy of a required certificate skips its dependents. `apply` applies remote mode, owner, and group changes and contacts a remote host only when its deploy records show something owed (see `renew`).

| Flag | Description |
| --- | --- |
| `--yes` | Approve externally visible actions non-interactively. Required when confirmation is needed and stdin is not a TTY. |
| `--no-deploy` | Reconcile canonical state, TLSA, and eligible ECH DNS without writing deploy targets, contacting remote hosts, or running reload hooks. Staged ECH DNS publication is held back until deploy state records that all deploy targets hold the staged key. |

### `gibcert issue [--new-key] <certificate>`

Issue one configured certificate.

For ACME certificates, this creates an ACME order and completes the configured challenge. For local CA certificates, this signs a leaf certificate from the configured local CA.

| Flag | Description |
| --- | --- |
| `--new-key` | Force certificate key rotation even if the certificate has `key.reuse`. |

### `gibcert renew [--max-jitter DURATION] [--no-jitter] [--no-deploy] [--verbose]`

Renew due certificates and reconcile all configured deploy targets.

A certificate is due when it is missing, unreadable, expired, inside its renewal window, has different configured names, was issued with another ACME `profile` or local `valid-for` than configured, or has a known issuer identity no longer accepted by the configuration. A recorded revocation, stored files that are incomplete or do not belong together, and a configured local CA that is not ready or has been replaced also make it due. `plan`, `apply`, `renew`, `list`, and `show` share this decision. Names are compared as sets with those recorded as requested for the stored leaf, ignoring order, DNS case, and equivalent IP spellings but treating wildcards exactly; the leaf must list every configured name, and extra SANs added by the CA are ignored. Without a matching issuance record, the actual SAN set must equal the configured names. Issuer comparison includes account, CA, issuer type, and ACME directory; a still-configured failover issuer is accepted. Imported certificates and incomplete legacy metadata do not establish issuer ownership. If `renew.before-expiry` is unset, the renewal window is one third of the current certificate lifetime, capped at 30 days.

Deployment reconciliation also runs for otherwise-current certificates (unless `--no-deploy` is set): missing or drifted files and pending per-target success hooks are retried from valid canonical material without reissuance or ACME jitter. The existing metadata, mode, and ownership rules apply. Content changes trigger the usual coalesced reloads; an unchanged target does not reload.

If the CA offered another form of a current certificate, such as the landmark-relative form of a Merkle Tree Certificate, `renew` also requests it and adds it to the stored credential list, even with `--no-deploy`. A form that is not available yet, or a failed request, does not change the exit status. See [Merkle Tree Certificates](usage.md#merkle-tree-certificates).

If `preferred-chain` no longer matches the stored chain of an otherwise-current certificate, `renew` and `apply` download the chains the CA offers for it and store the preferred one, without a new order. `plan` lists this as `chain CERT: select`. If that fails, the run reports it and exits `1`, but still deploys the stored chain. See [What a configuration change does](configuration.md#what-a-configuration-change-does).

TLSA reconciliation likewise runs for otherwise-current certificates with a `tlsa` block when the published owners differ from the configured `names` and ports, when no records were published yet, or when no published record covers the stored key (`stored key TLSA not published`). Records are republished from canonical material and records under owners that are no longer configured are removed; key rotation still waits for renewal. A failed reconciliation is reported (exit status `1`), but the stored material is still deployed unless TLSA records were published and none covers the stored key; then the deploy is held back until TLSA publication succeeds.

A remote host is contacted only when its deploy records show something owed: a recorded failure for that target and host, files not recorded as installed with the current content, or a changed `owner`, `group`, or `mode`. A host that already holds the current material is not contacted and may be offline. A host with a recorded failure is retried on every run until an attempt succeeds; `renew` exits `1` meanwhile. Remote hook output is always printed to stderr with a `HOST: ` prefix, also without `--verbose`; remote warnings follow the local rules.

For `requires`, a certificate that was not due and only failed its deploy or TLSA reconciliation still counts as satisfied, so its dependents proceed; the error is reported and `renew` exits `1`. A certificate that was due and failed issuance or its deploy still holds back its dependents. When `renew` stops early because the state lock could not be acquired, it still runs reload commands already queued for certificates deployed earlier in that run.

Configured `ech` blocks are also reconciled after certificates (without ACME jitter): due rotations, pending staged rollouts, retiring-key purges, local/remote deploy reconciliation, and DNS `HTTPS`/`SVCB` updates are processed and any shared `reload` commands are coalesced.

| Flag | Description |
| --- | --- |
| `--max-jitter DURATION` | Sleep up to this duration before each ACME renewal. Default is `5m`. |
| `--no-jitter` | Disable renewal jitter. |
| `--no-deploy` | Renew canonical state without deploying or reloading; pair with `gibcert deploy --all` and `--deploy-state-dir` for privilege-separated setups. |
| `--verbose` | Print certificate validity, renewal, and deployment activity. |

### `gibcert account list`

List configured ACME accounts (including implicit `ca:<name>` accounts referenced by configured certificates) alongside any orphaned stored accounts under `--state-dir`.

Statuses are:

- `ready`: local account key and registration metadata exist, record an account URL, and match the configured directory and email.
- `url-missing`: a local account key exists (for example from an offline bare-key import) without a recorded registration URL; `gibcert apply` looks up the account at the CA (`onlyReturnExisting`) or registers it.
- `unregistered`: configured, with no local key or metadata yet.
- `drift`: stored directory or email differs from configuration.
- `key-missing`, `key-error`, `meta-error`: local account state is incomplete or unreadable.
- `orphaned`: local state exists but is not referenced by the config.

### `gibcert account show <account>`

Show one ACME account's configuration status, CA directory, redacted proxy, email, registration URL, creation time, key algorithm, RFC 7638 JWK thumbprint, canonical paths (`account.key`, `account.json`), the key of an unfinished rotation (`account.key.next`), and any archived keys (`account-*.key`). Works for configured accounts, implicit `ca:<ca-name>` accounts, and orphaned stored accounts. If the config file is invalid, the stored state is still shown, with status `unknown` and exit code 1.

### `gibcert account rotate-key <account>`

Rotate an existing ACME account key using the ACME account key rollover flow.

The account must already be registered locally. The previous local `account.key` is archived next to the new key. For implicit accounts created by using `ca NAME` directly on a certificate, pass `ca:<ca-name>`.

gibcert stores the new key as `account.key.next` before requesting the rotation. If the request fails or is interrupted, keep both key files and run `gibcert account rotate-key` again. Commands that use the account also check which key the CA recognizes without registering a new account.

- If the CA recognizes the new key, gibcert promotes it to `account.key` and completes the rotation.
- If the CA still recognizes the old key, gibcert keeps both files because the original request may still take effect. `rotate-key` retries with the same staged key. Other commands continue using the old key and check again on the next use.
- If the CA cannot be reached or recognizes neither key, the command fails and both files are kept.

`gibcert account show` lists `account.key.next` while a rotation is unfinished.

### `gibcert account deactivate [--yes] <account>`

Deactivate an ACME account at its CA, then delete its local state. This cannot be undone: the CA refuses every further request signed by the account key, and ACME has no way to reactivate an account. Certificates the account issued stay valid, but the account key can no longer revoke them. Only [`gibcert revoke --cert-key`](#gibcert-revoke-flags-certificate) still can.

The account is refused while anything still needs it: a declaration in the config, a configured certificate that issues through it as primary or failover issuer, or any stored certificate that records it, even an expired one. Remove it from the config and revoke or delete those certificates first; `gibcert prune --certs --accounts --deactivate` can do the deleting and the deactivation in one run. The CA is the ACME directory recorded when the account was registered, so accounts that are no longer in the config can be deactivated. For implicit accounts, pass `ca:<ca-name>`.

gibcert asks for confirmation unless `--yes` is given. Local state is deleted only after the CA reports the account as `deactivated`. If the CA refuses or answers anything else, the error is printed and the local state is kept; CAs differ in whether they support deactivation. If the account is already deactivated at the CA, remove its local state with `gibcert prune --accounts` instead.

| Flag | Description |
| --- | --- |
| `--yes` | Approve deactivation non-interactively. |

### `gibcert ca list`

List built-in and configured CA profiles. Local CAs also show readiness and expiry, and `discontinued` marks a CA that no longer issues certificates.

### `gibcert ca show <ca>`

Show one CA profile. For local CAs, this includes the common name, validity period, status, and canonical CA paths. For ACME CAs, gibcert shows any configured `proxy` (with credentials redacted) and default `profile`, and fetches the directory to print its advertised metadata: terms of service, website, ARI renewal-info endpoint, whether external account binding (EAB) or in-band `onionCAA` is required, advertised `profiles`, and any CAA identities the CA recognises.

### `gibcert ca export [--der] <ca>`

Write a local CA certificate to stdout. This only supports `type local` CA profiles. By default the certificate is written as PEM; pass `--der` to emit binary DER instead, which is convenient for importing into trust stores that expect DER.

### `gibcert dns-persist install [--print] <certificate>`

Install the `dns-persist-01` standing TXT record for each name in the certificate. Without `--print`, gibcert publishes each record through the DNS provider configured for that name, and writes nothing if a name has no provider. With `--print`, gibcert prints the records and writes nothing. Wildcard names are installed with `policy=wildcard`.

The certificate's ACME account must already exist locally (run `gibcert apply` once first so the account URI is known). The CA identifier comes from `persist-identifier` on the `ca` block; built in for `letsencrypt` and `letsencrypt-staging`.

| Flag | Description |
| --- | --- |
| `--print` | Print the record(s) without writing them. |

### `gibcert dns-persist check <certificate>`

Look up the `_validation-persist.<domain>` TXT record for each name in the certificate and verify it authorizes the configured account at the configured CA. Wildcard names require a matching `policy=wildcard` record. Exit status `1` if any record is missing or does not match.

### `gibcert tlsa reconcile (--all | <certificate>...)`

Reconcile DANE TLSA records for the named configured certificates, or for every configured certificate with a `tlsa` block, using stored canonical certificate material.

This command does not issue, renew, or deploy certificates. For each certificate it reads the stored `cert.pem` and `privkey.pem`, ensures the current and staged next-key TLSA records are published through the certificate's configured `tlsa` providers, removes stale records known from gibcert metadata, and writes refreshed TLSA metadata. It is useful after a DNS provider or network failure interrupted TLSA publishing after certificate material had already been stored, after pointing `tlsa` blocks at a new DNS provider, and to apply `tlsa` changes such as `ttl` or `type` before the next renewal. Records left at a previous provider are not removed. `apply` and `renew` run the same reconciliation automatically when the published owners differ from the configured `names` and ports.

| Flag | Description |
| --- | --- |
| `--all` | Reconcile every configured certificate that has a `tlsa` block. Cannot be combined with certificate names. |

Certificates are processed one at a time, in the order given (configuration order with `--all`), under one state lock. Each has its own 10 minute limit.

Named certificates are checked before any DNS change is made: an unknown name, or a certificate without a `tlsa` block, fails the whole run with status `1`. A name given more than once is reconciled once.

A failure while reconciling one certificate is reported with its name, and the remaining certificates are still processed. Exit status is `1` if any certificate failed. When more than one certificate is selected, or with `--all`, a final line summarizes how many were reconciled, skipped, and failed.

With `--all`, a certificate that has no stored certificate or key yet is reported as skipped rather than failed. A certificate named explicitly in that state fails.

### `gibcert ech list`

List configured `ech` blocks (and any orphaned stored ECH directories) with `public-name`, KEM, status, next rotation time, deploy status, and DNS status.

### `gibcert ech show <name>`

Show one `ech` block's configuration, active/staged/retiring/standby key metadata, active base64 `ECHConfigList`, canonical state paths, DNS target publication state, per-target/per-file deploy status, and reload commands.

### `gibcert ech reconcile [--no-deploy] (--all | <name>...)`

Reconcile key rotation, retiring-key purge, local/remote deployment, and DNS `HTTPS`/`SVCB` publication for the named `ech` blocks, or with `--all` for every configured `ech` block. Follows deploy-before-DNS ordering: any deploy or reload failure while a staged key is pending holds back DNS publication.

With `--no-deploy`, deployment and reload hooks are skipped. When deploy targets are configured, a staged key's DNS publication is held back until deploy state records that all deploy targets hold the staged material (run `gibcert deploy --all` or `gibcert ech deploy --all`, then run `ech reconcile --no-deploy` again to publish DNS and promote the key).

| Flag | Description |
| --- | --- |
| `--all` | Reconcile every configured `ech` block. Cannot be combined with names. |
| `--no-deploy` | Stage keys and reconcile DNS without deploying or reloading. |

### `gibcert ech rotate [--force] [--purge-retiring] <name>`

Immediately generate and roll out a fresh ECH keypair for `<name>`, deploying to all targets, running reloads, and publishing in DNS.

| Flag | Description |
| --- | --- |
| `--force` | Discard an already-pending staged rollout and generate a fresh key. Without `--force`, `rotate` refuses to interrupt an incomplete staged rollout. |
| `--purge-retiring` | Emergency compromise response: immediately drop the old active and retiring keys from deployed files (writing a fresh unpublished standby key into `previous` if configured) and delete their private keys from canonical state without waiting for `rotate.grace-period`. |

### `gibcert ech deploy [--all] [--host NAME] [--recheck] [--verbose] [<name>]`

Deploy stored canonical ECH material for `<name>`, or with `--all` for every configured `ech` block with deploy targets. Writes only to `--deploy-state-dir` (never to `--state-dir`).

Deploying a single named block contacts every selected remote host regardless of deploy records so drifted remote files are repaired. With `--all`, up-to-date remote hosts are skipped unless `--recheck` is given, and coalesced `reload` commands run once at the end (unless `--host` is set).

| Flag | Description |
| --- | --- |
| `--all` | Deploy all configured `ech` blocks. Cannot be combined with `<name>`. |
| `--host NAME` | Restrict deployment to targets installed on `NAME`. |
| `--recheck` | With `--all`, contact every selected remote host even when deploy records are current. |
| `--verbose` | Print up-to-date targets and reload commands. |

### `gibcert ech export [--format b64|pem|raw|rdata] <name>`

Write the active (or staged) `ECHConfigList` for `<name>` to stdout.

| Flag | Description |
| --- | --- |
| `--format FORMAT` | Output format: `b64` (default, base64 with trailing newline), `pem` (`ECHCONFIG` PEM), `raw` (binary `ECHConfigList`), or `rdata` (`ech=<base64>` for DNS zonefiles and DNSControl). |

### `gibcert deploy [--all] [--host NAME] [--recheck] [--verbose] [<certificate>]`

Deploy stored canonical material to configured local and remote targets without issuing or renewing anything. Writes only to `--deploy-state-dir` (and takes its deploy lock there), so it works with read-only access to `--state-dir`.

- With `<certificate>`, deploys that single certificate, always contacts every selected remote host regardless of deploy records (repairing remote drift), and runs any `reload` commands if content changed (unless `--host` is set).
- With `--all`, deploys every configured certificate (in dependency order, skipping certs whose stored key lacks a required TLSA record) and every configured `ech` block, skips up-to-date remote hosts unless `--recheck` is set, and flushes coalesced `reload` commands once at the end (unless `--host` is set).

| Flag | Description |
| --- | --- |
| `--all` | Deploy all configured certificates and ECH blocks. Cannot be combined with `<certificate>`. |
| `--host NAME` | Restrict deployment to targets installed on `NAME`. Local targets and other hosts are skipped. |
| `--recheck` | With `--all`, contact every selected remote host even when deploy records are current. |
| `--verbose` | Print up-to-date targets and reload commands. |

Remote results are printed as `target@host`, for example `  nginx@web1: updated [fullchain key]` or `  nginx@web1: up to date`. Each remote host is independent: a failure on one host does not stop the others, and all failures are reported at the end with a non-zero exit status. Results of the hosts and targets that succeeded are still reported.

### `gibcert host test [NAME...]`

Check remote deploy hosts. With no names, every configured `host` block is tested; an unknown name is a usage error (status `2`).

For each host, gibcert connects over SSH to `gibcert-receive` and prints one line with the result and, on success, the login user, address, remote `gibcert-receive` version, and uid. It then does a dry-run installation of every certificate and ECH deploy target that installs on that host, sending only SHA-256 digests (never raw private key material). The dry run enforces the receiver's local policy flags (`--allow-dir`, `--no-hooks`, `--allow-hook`), creates no directories, writes no material, and runs no hooks: it reads existing destination files and probes permissions by creating and removing an empty `.gibcert-probe-*` file with the target owner, group, and mode in the destination directory or its nearest existing parent. A certificate that has not been issued yet (or an ECH block without stored keys) is tested with placeholder digests, which checks policy and permissions only.

Each target is reported as `CERT/TARGET: ok` (or `ech/NAME/TARGET: ok`) or `FAIL` with the reason. For permission failures gibcert also prints an example setup for an unprivileged deploy user and a pointer to [Remote deploy](remote-deploy.md).

The command never installs files and never runs hooks. Exit status is `0` only if every host and target is ok, otherwise `1`.

### `gibcert-receive` (separate binary)

Remote target hosts run the standalone `gibcert-receive` binary over SSH rather than a subcommand of `gibcert`. See [Remote deploy](remote-deploy.md#gibcert-receive) and `gibcert-receive(1)`.

### `gibcert revoke [flags] <certificate>`

Revoke a stored ACME certificate at the CA.

Local CA certificates cannot be revoked through this command.

A revoked certificate is never deployed again, neither by `apply` and `renew` nor by an explicit `deploy`. What happens next depends on the config:

- **The certificate is still configured**: it is due. The next `renew` or `apply` issues and deploys a replacement, and tries again on every run until that succeeds. Pass `--reissue` to do it right away. Copies that are already deployed stay in place until then, because removing them would take the service down.
- **You want to retire it**: remove it from the config, then run `gibcert delete --undeploy` to remove the local state and the deployed files. `gibcert delete --revoke --undeploy` does all of it in one step. `gibcert prune --certs` also deletes the state of revoked certificates that are not in the config, but not the deployed files.

After a revocation for `key-compromise` or with `--cert-key` the replacement always gets a new key, even with `key { reuse }`. For `tlsa` certificates this skips the pre-publish wait, like `issue --new-key`. After any other reason the usual key settings apply, unless `--reissue` is given.

If the CA reports that the certificate is already revoked, for example because the reply to an earlier attempt was lost, gibcert records the revocation and succeeds.

| Flag | Description |
| --- | --- |
| `--reason REASON` | Revocation reason. Default is `unspecified`. |
| `--reissue` | Issue and deploy a replacement after revocation. Uses a new certificate key. |
| `--cert-key` | Sign the request with the certificate key instead of the ACME account. See below. |
| `--ca NAME` | ACME CA profile that issued the certificate. Requires `--cert-key`. |
| `--directory URL` | ACME directory that issued the certificate. Requires `--cert-key`, mutually exclusive with `--ca`. |
| `--yes` | Approve revocation non-interactively. |

Supported revocation reasons:

- `unspecified`
- `key-compromise`
- `ca-compromise`
- `affiliation-changed`
- `superseded`
- `cessation-of-operation`
- `certificate-hold`
- `privilege-withdrawn`
- `aa-compromise`

CAs can refuse some of them. Let's Encrypt only accepts `unspecified`, `key-compromise`, `superseded`, and `cessation-of-operation`.

#### Revoking without the account

Normally the ACME account that issued a certificate revokes it. With `--cert-key` the request is signed with the private key of the certificate instead ([RFC 8555 section 7.6](https://datatracker.ietf.org/doc/html/rfc8555#section-7.6)), so it works if the account is lost, deactivated, or was never known, for example for an imported certificate:

```sh
gibcert import pem --name old --fullchain fullchain.pem --key privkey.pem
gibcert revoke --cert-key --ca letsencrypt --reason key-compromise old
```

- **Only use it if you can give up the key.** The CA can treat the request as proof that the key is compromised, whatever `--reason` says. Let's Encrypt always records `keyCompromise`, never issues for that key again, and revokes other certificates that use it. If the account still works, revoke without `--cert-key`.
- **The CA** is the one recorded with the certificate, unless `--ca` or `--directory` names another. If none is recorded, gibcert asks the CA that the config has for the certificate. A CA refuses certificates that it did not issue.
- **The key** must be stored with the certificate and belong to it. gibcert checks this before it contacts the CA. RSA and ECDSA keys work. gibcert cannot sign ACME requests with ML-DSA keys.

### `gibcert delete [--undeploy] [--revoke] [--reason REASON] [--yes] <certificate>`

Remove local certificate state. Optional flags can revoke the certificate first and remove previously deployed files.

| Flag | Description |
| --- | --- |
| `--undeploy` | Remove last deployed files when content still matches gibcert metadata. Files changed outside gibcert are skipped. |
| `--revoke` | Revoke the ACME certificate before deleting local state. This needs its account; without one, run `gibcert revoke --cert-key` first. |
| `--reason REASON` | Revocation reason for `--revoke`. Default is `unspecified`. |
| `--yes` | Approve deletion and revocation non-interactively. |

### `gibcert rename <old-name> <new-name>`

Rename stored certificate state and update the stored metadata name.

This command does not edit the configuration file. If the old name is still configured, gibcert prints a warning so you can update the matching `certificate` block.

### `gibcert prune [--certs] [--ech] [--accounts] [--cas] [--account-keys] [--include-valid] [--deactivate] [--except ID]... [--dry-run] [--yes]`

Remove local state the config no longer uses. Prune prints every item it examined and asks for confirmation before deleting anything. By default it only deletes local files: it does not revoke certificates, remove deployed files, edit DNS, or contact any CA. `--deactivate` is the one exception, described below.

Without a category flag, prune reviews all five categories interactively. `--yes` requires at least one category flag, so an unattended run has to name what it may delete. Prune refuses to run if the config fails to load or declares neither certificates nor ECH blocks, because a wrong `--config` would make every stored item look orphaned.

| Flag | Description |
| --- | --- |
| `--certs` | Prune certificate state that is not in the config and is expired, revoked, or has missing or unreadable metadata. |
| `--ech` | Prune orphan ECH state directories that are no longer configured. |
| `--include-valid` | With `--certs`, also prune orphan certificates that are still valid. Without it they are listed and kept. |
| `--accounts` | Prune accounts nothing uses. |
| `--deactivate` | With `--accounts`, deactivate each account at its CA before deleting its local state. This cannot be undone. |
| `--cas` | Prune local CAs nothing uses. |
| `--account-keys` | Prune superseded `account-*.key` archives left by `account rotate-key`, keeping the newest archive of each account. |
| `--except ID` | Keep this item. Repeatable. IDs are printed by `--dry-run`. An ID that matches no item is an error. |
| `--dry-run` | Print what would be pruned without removing anything. A dry run is read-only and does not take the state lock. |
| `--yes` | Approve removal non-interactively. |

```text
$ gibcert prune --dry-run
remove  cert/old.example.com  not in config; expired 2026-08-01
keep    cert/spare.example    not in config; valid until 2027-02-01 (use --include-valid)
remove  account/ca:buypass    not in config; no remaining certificate uses it
        directory: https://api.buypass.com/acme/directory
        note: local only; the CA registration stays and the account key is deleted permanently
keep    account/custom        in use: declared in config
```

Items are identified as `cert/NAME`, `ech/NAME`, `account/NAME`, `ca/NAME`, and `account-key/ACCOUNT/FILE`. Implicit ACME accounts are named `ca:<ca>`, for example `account/ca:letsencrypt`.

Accounts and local CAs are only removed when nothing that stays needs them. An account is in use when it is declared in an `account` block, when a configured certificate issues through it as primary or failover issuer (the only way an implicit `ca:<ca>` account counts), or when a certificate that stays records it in its metadata. A local CA is in use when it is declared in a `ca` block or when a certificate that stays was signed by it. What stays depends on your selection: `--except cert/NAME` also keeps the account and CA that certificate needs, and `--accounts` without `--certs` keeps every account an orphan certificate still needs.

`--deactivate` is the only way prune contacts a CA. For every account selected for removal it deactivates the account at the CA recorded for it, then deletes the account's local state (see `gibcert account deactivate`). An account whose deactivation fails keeps its local state, the other items are still processed, and prune exits with status `1`, so a later run can retry. If an account is already deactivated at the CA, run prune without `--deactivate` to remove its local state. A dry run never contacts a CA, and `--yes` still requires `--accounts` to be named.

Limits to know before confirming:

- Without `--deactivate`, account removal is local only. The registration at the CA stays, and the account key is deleted permanently.
- Files are deleted, not wiped. Private keys can remain recoverable from the storage medium.
- Removing a certificate leaves its published TLSA records, deployed files, and CA-side validity alone. Prune prints a warning for each of these. Use `gibcert delete --undeploy --revoke` when they matter.
- Prune never removes `account.key.next` or `privkey-next.pem` on their own; a staged key only goes together with the whole certificate or account directory it belongs to. It also ignores symlinks and files that do not match the categories above.

### `gibcert list`

List configured certificates with compact certificate, issuer, renewal, and deploy status.

Certificate statuses are:

- `missing`: no readable local leaf certificate.
- `valid`: local certificate is current and is not due for renewal.
- `due`: local certificate needs renewal or replacement because of its renewal window, ARI, configured names, key algorithm/size, or known issuer identity, or local CA readiness.
- `expired`: local certificate is expired.
- `revoked`: local metadata records a successful revocation.
- `meta-error`: local certificate metadata exists but is unreadable.

Deploy statuses are:

- `ok`: configured deploy files match the canonical stored material.
- `never`: configured deploy files are absent and no prior deploy is recorded.
- `missing`: previously deployed files are absent.
- `stale`: configured deploy files differ from canonical stored material.
- `partial`: configured deploy files have mixed statuses.
- `error`: at least one configured deploy path could not be read.
- `failed`: the last deploy attempt to a remote host failed; `show` prints `FAILED since TIME: ERROR` for that target.
- `-`: no deploy target, or no canonical material is available yet.

### `gibcert show <certificate>`

Show one configured certificate, its issuer/account context (including any redacted `proxy` URL), Tor `.onion` key/CAA configuration (when set), local status, renewal timing, stored metadata, canonical state paths, TLSA state, and deploy targets with per-file status.

### `gibcert import [client] [flags] <path>`

Import ACME accounts and certificate material from another ACME client's state directory into gibcert's canonical state. For a complete migration walkthrough, see the [Migration guide](migration.md).

When `<client>` is omitted (or set to `auto`), gibcert detects the client layout from `<path>` (`acme.sh`, `caddy`, `certbot`, `dehydrated`, `lego`, or `uacme`). By default, **both accounts and certificates** are imported; pass `--accounts` or `--certs` to limit the run to one category.

Imported accounts are stored under `<state-dir>/accounts/<name>/` (directory mode `0700`, `account.key` PKCS#8 PEM and `account.json` both mode `0600`). Account keys may be PEM (PKCS#8, PKCS#1, or SEC1 EC) or RFC 7517 JWK JSON (such as Certbot's `private_key.json`) using RSA or ECDSA P-256/P-384/P-521. Accounts the source client records as `deactivated` or `revoked` are skipped unless `--force` is passed.

Target account names are resolved in order:

1. Explicit `--map` or `--name` override (accepting `ca:<ca-name>` for implicit accounts).
2. A match in `--config` by ACME directory URL. If several source accounts use that directory, the configured name goes to the one with the configured email; without such a match the names below are used and the account is reported as `ambiguous config match`, so pick one with `--map`.
3. The matching CA profile name (such as `letsencrypt` or `zerossl`) or sanitized CA hostname, with a suffix when multiple accounts share a CA or the name is already configured for another account.

The config file is optional, but one that exists must be valid: it determines account names, custom CA profiles, and the proxy for `--verify`.

When an imported certificate belongs to an account that gibcert holds the key of (for example via Certbot's `renewal/<name>.conf`), `CertMeta.Account` records that account so `gibcert revoke` and `gibcert prune` recognise it, while `IssuerType` remains `imported`. If another account key is already stored under the target name, the source account is skipped and its certificates are imported without an account.

Supported client layouts:

- `acme.sh`: walks `ca/` (and legacy root `account.key`) for `account.key`, `ca.conf` (`ACCOUNT_URL`, `CA_EMAIL`), `account.json`, and `account.conf` (`ACCOUNT_EMAIL`), plus per-domain certificate directories (`example.com_ecc` defaults to `example.com-ecc`).
- `caddy`: reads CertMagic storage under `acme/<ca-slug>/users/<user>/` (`*.key`, `*.json`) and `certificates/<ca-slug>/<domain>/` (`<domain>.crt`, `<domain>.key`). The directory URL of a custom CA is read from `<domain>.json`; older Caddy releases such as 2.6 do not record it, so pass `--directory URL` for those. Certificates from Caddy's internal CA are imported without an account.
- `certbot`: walks `accounts/` for `private_key.json` (JWK), `regr.json`, and `meta.json`, cross-referenced with `renewal/*.conf` (`account` and `server`), plus `live/<name>/`.
- `dehydrated`: reads `accounts/<base64url-ca>/` (`account_key.pem`, `account_id.json`, `registration_info.json`, `deactivated`) and `certs/<alias>/` using `config` for CA resolution.
- `lego`: reads `accounts/<server>/<user>/` (`keys/<user>.key`, `account.json`) and `certificates/` (`*.key`, `*.crt`, optional `*.issuer.crt` and `*.json`).
- `uacme`: reads `private/key.pem` and `<domain>/cert.pem` + `private/<domain>/key.pem`. Because `uacme` does not persist the ACME directory URL on disk, pass `--ca` or `--directory` (and optionally `--verify`) to record the directory and recover the account URL.

| Flag | Description |
| --- | --- |
| `--accounts` | Import only ACME accounts. Without `--accounts` or `--certs`, both are imported. |
| `--certs` | Import only certificates. |
| `--only ID` | Import only matching items (`account/NAME`, `cert/NAME`, or bare source/target name). Repeatable. Unmatched patterns are an error. |
| `--except ID` | Skip matching items. Repeatable. Unmatched patterns are an error. |
| `--map SRC=DST` | Rename a discovered account or certificate (`SRC` matches `account/...`, `cert/...`, or an unambiguous bare name). Repeatable. |
| `--name NAME` | Store a single selected account or certificate under `NAME`. Accounts count as items, so combine it with `--certs` or `--only` to name the only certificate. |
| `--ca NAME` | Fallback ACME CA profile when the source does not record a directory URL. Mutually exclusive with `--directory`. |
| `--directory URL` | Fallback ACME directory URL. Mutually exclusive with `--ca`. |
| `--verify` | Verify imported accounts against their CA (`onlyReturnExisting: true`, RFC 8555 section 7.3.1), confirming `status == "valid"` and recovering missing account URLs and emails without ever registering a new account. Offline by default. |
| `--proxy URL` | Proxy URL for `--verify` (overrides any configured CA/account proxy). Requires `--verify`. |
| `--print-config` | Write starter `gibcert.scfg` blocks for imported/planned items to stdout (status output goes to stderr). Items that `--config` already defines are only listed in a comment. Never edits config files and never prints secrets. |
| `--dry-run` | Print what would be imported without creating directories or writing state. |
| `--force` | Overwrite existing canonical state, archiving a replaced key first. Re-importing the same certificate under the same name preserves its revocation. |

### `gibcert import account [flags] --name NAME --key FILE [--ca CA | --directory URL] [--email EMAIL] [--url URI]`

Import an individual ACME account private key file (PEM or Certbot JWK JSON) into `<state-dir>/accounts/<name>/`. Useful for clients without a fixed state directory layout (such as OpenBSD `acme-client`) or account backups.

When neither `--ca` nor `--directory` is passed and `--config` defines an account matching `--name`, its directory and email are inherited automatically. When imported without `--url` (and without `--verify`), `gibcert plan` reports an account `lookup` and `gibcert apply` performs a read-only `GetAccount` (`onlyReturnExisting: true`) first so already-registered accounts (including EAB-bound accounts) recover their URL without re-registering.

| Flag | Description |
| --- | --- |
| `--name NAME` | Target gibcert account name (may be `ca:<ca-name>` for an implicit account). Required. |
| `--key FILE` | Path to account private key (PEM or JWK JSON). Required. |
| `--ca NAME` | ACME CA profile name. Mutually exclusive with `--directory`. |
| `--directory URL` | ACME directory URL. Mutually exclusive with `--ca`. |
| `--email EMAIL` | Contact email to record in `account.json`. |
| `--url URI` | Registered ACME account URL to record in `account.json`. |
| `--verify` | Verify the account key at the CA (`onlyReturnExisting: true`) and recover missing URL/email. |
| `--proxy URL` | Proxy URL for `--verify`. Requires `--verify`. |
| `--print-config` | Print a starter `account` (and custom `ca`, if needed) block to stdout. |
| `--dry-run` | Preview without writing state. |
| `--force` | Overwrite existing account state and archive the prior `account.key`. |

### `gibcert import pem|cert [flags] --name NAME --key KEY (--cert CERT [--chain CHAIN] | --fullchain FULLCHAIN)`

Import explicit PEM certificate material into gibcert's canonical state (`import cert` is an alias for `import pem`).

The importer derives certificate names, serial number, validity, and expiry from the leaf certificate. It does not edit the configuration file; pass `--print-config` to print a starter `certificate` block to stdout.

| Flag | Description |
| --- | --- |
| `--name NAME` | Store the imported certificate under this gibcert name. Required. |
| `--key KEY` | Private key PEM for the leaf certificate. Required. |
| `--cert CERT` | Leaf certificate PEM. Mutually exclusive with `--fullchain`. |
| `--chain CHAIN` | Chain certificate PEM. Only valid with `--cert`. |
| `--fullchain FULLCHAIN` | Fullchain PEM. The first certificate is treated as the leaf, and the remaining certificates as the chain. |
| `--account NAME` | Record `account` in certificate metadata (for `revoke` and `prune`). |
| `--ca NAME` | Record the directory of ACME CA profile `NAME` in metadata. |
| `--directory URL` | Record `URL` in metadata. Mutually exclusive with `--ca`. |
| `--print-config` | Print a starter `certificate` block to stdout. |
| `--dry-run` | Print what would be imported without writing state. |
| `--force` | Overwrite existing canonical state and archive a replaced private key. Re-importing the same certificate under the same name preserves its revocation. |

## Exit Status

| Status | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Runtime error, config error, validation error, or cancelled confirmation. |
| `2` | Usage error or unsupported flag value. |
