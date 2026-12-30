# Usage Guide

This guide shows the common gibcert workflow: write a config, check it, preview the plan, apply it, then renew from a timer.

## Paths

On Linux and other FHS-style Unix systems, root uses:

- Config: `/etc/gibcert/gibcert.scfg`
- State: `/var/lib/gibcert`
- Runtime: `/run/gibcert`
- Cache: `/var/cache/gibcert`

On Linux, the BSDs, illumos, and Solaris, regular users follow XDG paths:

- Config: `$XDG_CONFIG_HOME/gibcert/gibcert.scfg` or `~/.config/gibcert/gibcert.scfg`
- State: `$XDG_STATE_HOME/gibcert` or `~/.local/state/gibcert`
- Runtime: `$XDG_RUNTIME_DIR/gibcert` if set, otherwise the state directory
- Cache: `$XDG_CACHE_HOME/gibcert` or `~/.cache/gibcert`

On macOS, regular users use:

- Config: `~/Library/Application Support/gibcert/gibcert.scfg`
- State: `~/Library/Application Support/gibcert/state`
- Runtime: `$TMPDIR/gibcert`
- Cache: `~/Library/Caches/gibcert`

On Windows, users use:

- Config: `%AppData%\gibcert\gibcert.scfg`
- State: `%LocalAppData%\gibcert\state`
- Runtime: `%LocalAppData%\gibcert\run`
- Cache: `%LocalAppData%\gibcert`

On Plan 9, users use:

- Config: `$home/lib/gibcert/gibcert.scfg`
- State: `$home/lib/gibcert/state`
- Runtime: the state directory
- Cache: `$home/lib/cache/gibcert`

You can override the main paths with global flags:

```sh
gibcert --config ./gibcert.scfg --state-dir ./state check
```

Global flags are parsed before the command name.

Environment overrides are also supported:

- `GIBCERT_CONFIG`
- `GIBCERT_STATE_DIR`
- `GIBCERT_DEPLOY_STATE_DIR`
- `GIBCERT_RUNTIME_DIR`
- `GIBCERT_CACHE_DIR`

## First Configuration

The packaged config includes `/etc/gibcert/conf.d/*.scfg`. A simple HTTP-01 setup can live in `/etc/gibcert/conf.d/example.com.scfg`.

```scfg
account letsencrypt {
  ca letsencrypt
  email admin@example.com
}

challenge http-01 {
  webroot /var/www/acme-challenge
}

certificate example.com {
  account letsencrypt
  names example.com www.example.com

  deploy nginx {
    fullchain /etc/nginx/tls/example.com/fullchain.pem
    key /etc/nginx/tls/example.com/privkey.pem
    owner root
    group www-data
    mode 0640
    after "systemctl reload nginx"
  }
}
```

Your web server must serve files under:

```text
http://example.com/.well-known/acme-challenge/
```

from the configured `webroot`.

## DNS-01 With An External Provider

HTTP-01 needs a web server that can serve the challenge files. DNS-01 is the
usual path for wildcards and for hosts that cannot serve `/.well-known`.
gibcert includes RFC 2136/nsupdate and PowerDNS. For other DNS services,
install a [gibdns](https://gitfield.org/gibdns/gibdns) provider binary and
use the `exec` driver.

Official providers and install links are in
[External DNS Providers](exec-dns-providers.md). Cloudflare, for example:

1. Install `gibdns-cloudflare` from its
   [releases](https://gitfield.org/gibdns/gibdns-cloudflare/releases) or
   with `make install PREFIX=/usr/local`.
2. Store a scoped API token with `Zone.DNS:Write` at
   `/etc/gibcert/cloudflare-token` (mode `0600`).
3. Add a provider and certificate:

```scfg
provider cloudflare {
  type dns
  driver exec
  command /usr/libexec/gibdns/gibdns-cloudflare
  zone example.com.

  secret api-token {
    file /etc/gibcert/cloudflare-token
  }
}

certificate wildcard-example.com {
  account letsencrypt
  names example.com *.example.com

  challenge dns-01 {
    provider cloudflare
    propagation-timeout 120s
  }

  deploy nginx {
    fullchain /etc/nginx/tls/example.com/fullchain.pem
    key /etc/nginx/tls/example.com/privkey.pem
    owner root
    group www-data
    mode 0640
    after "systemctl reload nginx"
  }
}
```

Then continue with `gibcert check`, `gibcert plan`, and `gibcert apply` as
below. A complete copy of this example is `contrib/examples/dns-cloudflare.scfg`.
deSEC and Gcore follow the same shape with different binary and secret names;
Gcore cannot publish TLSA.

If one certificate covers zones at different DNS providers, repeat `provider`
in the `challenge` block with the domains each one serves. See
[Multiple DNS providers](configuration.md#multiple-dns-providers) and
`contrib/examples/dns-multiple-providers.scfg`.

## Tor `.onion` Certificates (RFC 9799)

ACME certificates for Tor v3 `.onion` services support `http-01`, `tls-alpn-01`,
and `onion-csr-01` (which also supports wildcards like `*.<v3>.onion`). Route
ACME traffic over Tor by setting `proxy socks5h://127.0.0.1:9050` on the `ca`
or `account` block, and point `onion { ... }` at the hidden service directory
or a `systemd-credential` / key file:

```scfg
ca acmeforonions {
  type acme
  directory http://acme.api.35ukth27shac6ef2n3brtcjoft3yg64qxjkadvkx7ueytjolzvbyvnqd.onion/directory
  proxy socks5h://127.0.0.1:9050
}

certificate my-onion {
  ca acmeforonions
  names 5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion *.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion
  challenge onion-csr-01

  onion {
    hs-dir /var/lib/tor/my-onion
  }
}
```

See `contrib/examples/onion-csr-01.scfg` for a complete example including
`systemd-credential` and in-band `onionCAA` options. Note that publicly trusted
ACME CAs publish issued certificates to Certificate Transparency logs, exposing
the `.onion` address publicly; use a local CA for private services.

## Check And Preview

Validate syntax, references, deploy paths, root-only ownership settings, and HTTP-01 webroot writability:

```sh
gibcert check
```

Preview what `apply` would do:

```sh
gibcert plan
```

The plan can include account registration, certificate issuance or renewal, local CA creation, deploy updates, hooks, and orphaned local state.

## Apply Configuration

Run:

```sh
gibcert apply
```

If the plan includes externally visible ACME actions, gibcert asks for confirmation. In unattended environments, pass:

```sh
gibcert apply --yes
```

`apply` reconciles every configured certificate. It issues or renews due certificates, then deploys stored material to each `deploy` target.

## Renew From A Timer

For normal operation, run:

```sh
gibcert renew --verbose
```

`renew` issues certificates that are missing, unreadable, expired, revoked, inside their renewal window, or no longer match their configured names or known issuer identity. It also replaces a certificate whose [stored files](#stored-files) are incomplete or do not belong together. `plan`, `apply`, `renew`, `list`, and `show` use the same currentness decision. A missing or unready configured local CA also makes the certificate due. If `renew.before-expiry` is unset, the renewal window is one third of the current certificate lifetime, capped at 30 days. This keeps short-lived certificates on a shorter cadence while preserving the old 30-day window for typical 90-day certificates.

Adding or removing a name replaces the leaf even while it is valid. So does another ACME `profile`, or another `valid-for` with a local CA. Another `preferred-chain` only replaces the stored chain. See [What a configuration change does](configuration.md#what-a-configuration-change-does). Reordering names, changing DNS case, or using an equivalent IP spelling does not; wildcard names are compared exactly, not as hostname patterns. Names are compared with those recorded as requested for the stored leaf, so extra SANs added by the CA do not cause repeated renewal. Without a matching issuance record, the actual SAN set must equal the configured names. Changing the issuing account, CA, issuer type, or ACME directory also replaces a leaf when stored metadata identifies its issuer. A configured failover issuer remains acceptable until normal renewal, including legacy records naming the primary account with the failover's CA and directory. Imported certificates and incomplete legacy metadata do not establish issuer ownership.

Every configured deploy target is reconciled even when its certificate is current. After correcting a failed target or hook, the next timer run retries deployment from stored canonical material without issuing another certificate. Local drift, permissions, ownership, and pending success hooks use the same policy as `deploy`. Remote hosts are contacted only for material or attributes owed according to deploy records, or to retry a recorded failure; use `gibcert deploy CERT` to check and repair remote drift. Changed content triggers coalesced reloads; a no-op does not repeat hooks or reloads. Deployment-only work does not use ACME renewal jitter.

For `requires`, a certificate that was not due still counts as satisfied when only its deploy or TLSA reconciliation fails: dependents proceed, but the run reports the error and exits 1. A due certificate whose issuance or deploy fails still gates dependents. In `apply`, a failed deploy gates dependents; a TLSA failure does so only when deployment is held back.

Current certificates with a `tlsa` block are reconciled when published owners change, no records were published yet, or no published record covers the stored key. A reconciliation error does not prevent deploying stored material unless records were published and none covers that key. Default TLSA owners use DNS names only; an IP-only certificate must set `tlsa names` or omit the block.

For ACME certificates, gibcert also consults ACME Renewal Information (ARI, RFC 9773) when the CA advertises it. Before deciding what is due, `renew` fetches each CA's suggested renewal window and caches it; if the CA suggests renewing earlier than the normal expiry-based window (for example during a mass-revocation event), the certificate becomes due then. ARI can only pull renewal earlier, never later, and a CA without ARI support or an unreachable server falls back silently to the expiry-based decision. The CA's `Retry-After` is honored, so cached suggestions are reused until it elapses.

ACME renewals sleep for a random duration up to 5 minutes before each renewal. This spreads load when many machines renew at the same time. Use `--no-jitter` to disable this or `--max-jitter 30m` to choose another maximum. Local CA renewals do not jitter.

See [Systemd Setup](systemd.md) for the shipped service and timer examples, including the two-phase setup that runs `gibcert renew --no-deploy` and `gibcert deploy --all` in separate systemd services with read-only canonical state on the deployer.

### Merkle Tree Certificates

Some ACME CAs can issue Merkle Tree Certificates (MTCs), which authenticate a server with post-quantum ML-DSA keys. This is experimental: the [specification](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) is still a draft, and Let's Encrypt only offers MTCs in staging. Select the CA's profile and key type:

```scfg
certificate example.com-mtc {
  ca letsencrypt-staging
  names example.com
  profile mtcshortlived
  key {
    type mldsa44
  }
  challenge http-01 {
    webroot /var/www/acme-challenge
  }
  deploy nginx {
    credential-list /etc/nginx/tls/example.com/mtc.pem
    key /etc/nginx/tls/example.com/mtc.key
  }
}
```

Clients without MTC support need an ordinary certificate, so configure a second `certificate` block for the same names.

An MTC comes in two forms with the same key. The *standalone* form is issued right away. The smaller *landmark-relative* form follows later, often within hours, and only works for clients that already know the CA's latest landmarks. A TLS server picks the form for each client with [trust anchor IDs](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/), so it must support those to use the landmark-relative form.

`credential-list` deploys both forms in one file, landmark-relative first. Each starts with the `CERTIFICATE PROPERTIES` block from the CA, which tells the server which clients to send it to. `cert`, `chain`, and `fullchain` always hold the standalone form.

gibcert deploys the standalone form without waiting. If the CA offers a landmark-relative form, later `gibcert renew` runs request it, no sooner than the CA's `Retry-After`, and redeploy the list once it is available. A failed request is retried by the next run and never fails the run; use `--verbose` to see it, and `gibcert show` to see what is pending. Each renewal starts again with the standalone form. With a daily timer the landmark-relative form can therefore be missing for a day or more of a six-day certificate, so run `gibcert renew` more often, such as hourly, if that matters.

If the CA sends no properties, or for an imported certificate, the block is empty and a server has nothing to select the certificate by.

## Inspect State

List configured certificates with certificate, renewal, issuer, and deploy status:

```sh
gibcert list
```

Show one certificate with stored metadata, renewal timing, canonical paths, TLSA state, and deploy-file status:

```sh
gibcert show example.com
```

Show CA profiles and ACME accounts:

```sh
gibcert ca list
gibcert ca show letsencrypt
gibcert account list
gibcert account show letsencrypt
```

For local CAs, export the CA certificate:

```sh
gibcert ca export internal > internal-ca.pem
```

## Manual Operations

Issue one certificate regardless of the renewal plan:

```sh
gibcert issue example.com
```

Before replacing stored ACME material, gibcert validates every certificate in the selected chain and checks the leaf against the requested key and names. Every requested name must appear literally among the leaf SANs (DNS case and equivalent IP spellings are normalized; a wildcard SAN does not cover a requested hostname). Extra SANs are accepted. Certificates must be suitable for TLS server use and currently valid, except for a `notBefore` up to 5 minutes ahead of the local clock. An invalid CA response leaves the existing certificate, private key, metadata, key archives, and staged TLSA key unchanged. This validation does not require a system-trusted root, so private ACME servers remain supported.

Force a new certificate key:

```sh
gibcert issue --new-key example.com
```

Deploy already stored material for one certificate, or reconcile all configured certificate and ECH deploys:

```sh
gibcert deploy example.com
gibcert deploy --all
```

Revoke an ACME certificate:

```sh
gibcert revoke --reason key-compromise --yes example.com
```

gibcert does not deploy a revoked certificate again. If it is still in the config, the next `renew` or `apply` replaces it, with a new key after `key-compromise` or `--cert-key`. To retire it instead, remove it from the config and run `gibcert delete --undeploy example.com`. See [`gibcert revoke`](cli-reference.md#gibcert-revoke-flags-certificate).

Revoke and immediately issue a replacement with a new key:

```sh
gibcert revoke --reason key-compromise --reissue --yes example.com
```

If the ACME account is lost, or the certificate was imported without one, sign the request with the certificate key instead. The CA may then block that key for good, so prefer the account while it works:

```sh
gibcert revoke --cert-key --yes example.com
```

Delete local certificate state:

```sh
gibcert delete --yes example.com
```

Delete local state and remove previously deployed files if their content still matches gibcert metadata:

```sh
gibcert delete --undeploy --yes example.com
```

## Pruning Stale State

Certificates removed from the config keep their local state, and accounts and local CAs outlive the certificates that used them. `gibcert prune` finds what the config no longer uses. Review it first:

```sh
gibcert prune --dry-run
```

Each line is `remove` or `keep`, with an item ID and the reason. Run `gibcert prune` to review everything and confirm interactively, or choose categories:

```sh
gibcert prune --certs --accounts
```

Valid certificates that are no longer configured are kept unless you add `--include-valid`. To protect a single item, pass its ID from the dry run:

```sh
gibcert prune --certs --accounts --except account/ca:zerossl
```

An unattended run, for example from a timer, has to name its categories:

```sh
gibcert prune --certs --account-keys --yes
```

By default prune only deletes local files. It does not revoke, undeploy, edit DNS, or deactivate accounts at the CA, and it prints a warning for artifacts that outlive a removed certificate. See the [CLI reference](cli-reference.md) for how dependencies between certificates, accounts, and CAs are resolved.

To also deactivate the accounts it removes at their CA, add `--deactivate`. This cannot be undone: the CA refuses every further request signed by the account key, so it can no longer revoke what the account issued.

```sh
gibcert prune --certs --accounts --deactivate
```

Deactivate a single account, for example one whose key was compromised or decommissioned:

```sh
gibcert account deactivate ca:zerossl
```

gibcert refuses while the config or any stored certificate still needs the account, so revoke or delete those certificates first. The local state is deleted only after the CA confirms the deactivation.

## Stored Files

For each certificate, gibcert stores canonical material under the state directory:

```text
certs/<name>/cert.pem
certs/<name>/chain.pem
certs/<name>/fullchain.pem
certs/<name>/credential-list.pem
certs/<name>/privkey.pem
certs/<name>/meta.json
```

Deployed files are copies of this canonical material. Private keys are written with mode `0600` by default. Certificate files are written with mode `0644` by default. A `deploy.mode` setting overrides the mode for all files in that deploy target.

When a certificate key is replaced, gibcert archives the previous key in the certificate state directory and prunes older private key archives.

These files are replaced as one unit. gibcert first writes the complete new set, including `meta.json`, to `certs/<name>/.staging`, and commits it by renaming that directory to `.pending`. If anything fails before that, the previous files are untouched. If gibcert is interrupted later, the next command that changes state (such as `renew` or `apply`) finishes moving the files into place without issuing another certificate. Do not edit or delete `.pending` yourself.

Before deploying, gibcert checks that the key, certificate, full chain, chain, and credential list belong together, and refuses to install a mix. A certificate whose stored files do not match and cannot be finished is due for renewal.

For each configured `ech` block, gibcert stores canonical ECH keypairs and metadata under:

```text
ech/<name>/keys/<key-id>.key
ech/<name>/keys/<key-id>.echconfig
ech/<name>/meta.json
```

Unlike certificate keys, expired ECH private keys are deleted from canonical state (never archived) once their retiring grace period elapses and all deploy targets have been updated, preserving forward secrecy.

Deploy tracking state and `deploy.lock` live in `--deploy-state-dir` (default `<state-dir>/deploys`), separated from canonical issuer state so `gibcert deploy` and `gibcert ech deploy` can run against a read-only `--state-dir`.

## Importing Existing Accounts And Certificates

Importing copies existing ACME accounts and certificate material into gibcert's canonical state. It never edits your configuration file; pass `--print-config` to print starter `account` and `certificate` blocks for review. For a complete migration walkthrough, including cutting a previous client over and rolling back, see the [Migration guide](migration.md).

By default, `gibcert import` auto-detects the source client (`certbot`, `acme.sh`, `dehydrated`, `lego`, `caddy`, or `uacme`) and imports **both** ACME accounts and certificates:

```sh
# Preview what would be imported and print starter config blocks:
gibcert import --dry-run --print-config /etc/letsencrypt

# Import accounts and certificates from Certbot, acme.sh, dehydrated, lego, Caddy, or uacme:
gibcert import /etc/letsencrypt
gibcert import ~/.acme.sh
gibcert import /etc/dehydrated
gibcert import .lego
gibcert import /var/lib/caddy/.local/share/caddy
gibcert import --ca letsencrypt --verify /etc/ssl/uacme
```

You can also name the client explicitly (`gibcert import certbot /etc/letsencrypt`), limit to one category (`--accounts` or `--certs`), filter items (`--only`, `--except`), or rename items during import (`--map SRC=DST`, or `--name NAME` for a single selected item):

```sh
gibcert import acme.sh --map letsencrypt=prod-le --map example.com_ecc=example.com ~/.acme.sh
gibcert import certbot --accounts --verify /etc/letsencrypt
gibcert import certbot --certs --only example.com /etc/letsencrypt
```

To import an individual ACME account key (PEM or Certbot JWK JSON — useful for OpenBSD `acme-client` or backups):

```sh
gibcert import account --name letsencrypt --key /etc/acme/letsencrypt-privkey.pem --ca letsencrypt --verify
```

To import explicit PEM certificate files (`import cert` is an alias for `import pem`):

```sh
gibcert import pem --name example.com --fullchain fullchain.pem --key privkey.pem
gibcert import pem --name example.com --cert cert.pem --chain chain.pem --key privkey.pem
```

Inspect imported accounts with `gibcert account list` and `gibcert account show <name>`. After adding matching `account` and `certificate` blocks (with your `challenge` and `deploy` settings) to `gibcert.scfg`, run `gibcert check` and `gibcert plan`.

Imports are offline by default. Adding `--verify` sends a read-only RFC 8555 `onlyReturnExisting` lookup to confirm the account is still valid at the CA and recover any missing account URL or email without ever creating a new account. Even if an account key was imported offline without a URL, `gibcert apply` performs that lookup first so already-registered accounts (including EAB-bound accounts) keep their existing registration.

The first renewal of an imported certificate omits the ARI `replaces` hint: imported material does not establish that this account obtained the original certificate, and some CAs reject the hint from another account. The renewal still uses a normal ACME order, subject to the CA's usual authorization and rate limits. After gibcert issues a certificate, it sends `replaces` on subsequent orders when the stored leaf, account, and directory match. If the CA rejects the hint, gibcert retries the order once without it; that order may then count against the CA's rate limits.

## Hooks

A deploy target stages all files and their attributes before running its `before` hook, then replaces the files and runs `after`. `before` runs only for changed content and requires an `after` hook so a stopped service has a recovery action. Installation failures roll back earlier replacements. Recovery runs with `GIBCERT_EVENT=rollback-deploy` only if `before` actually ran, and only after a failed `before` or a completed rollback; it is suppressed if rollback fails. A failed success hook leaves the complete new set installed, still triggers reload commands for changed content, and is retried on a later deploy without another reload. Attribute-only changes run no hooks.

If a remote hook exits but leaves a background process holding its output, gibcert waits at most 5 seconds, then warns and discards further output.

```scfg
deploy nginx {
  fullchain /etc/nginx/tls/example.com/fullchain.pem
  key /etc/nginx/tls/example.com/privkey.pem
  before "systemctl stop nginx"
  after "systemctl start nginx"
}
```

Hooks run through the platform shell (`sh -c` on Unix-like systems, `cmd /C` on Windows, and `rc -c` on Plan 9) with these environment variables:

- `GIBCERT_HOOK_API`
- `GIBCERT_EVENT`
- `GIBCERT_CERT`
- `GIBCERT_DEPLOY_TARGET`
- `GIBCERT_CHANGED`
- `GIBCERT_CERT_PATH`
- `GIBCERT_CHAIN_PATH`
- `GIBCERT_FULLCHAIN_PATH`
- `GIBCERT_CREDENTIAL_LIST_PATH`
- `GIBCERT_KEY_PATH`
- `GIBCERT_CERT_DER_PATH`
- `GIBCERT_KEY_DER_PATH`

`GIBCERT_CHANGED` is a comma-separated list of changed material kinds such as `cert`, `chain`, `fullchain`, `credential-list`, `key`, `cert-der`, and `key-der`.
`GIBCERT_EVENT` is `before-deploy` for a `before` hook, `after-deploy` for a successful replacement, and `rollback-deploy` when `after` is invoked for recovery. Individual renames are atomic, but a multi-file update is not crash-atomic. Stop/start hooks prevent a running service from observing the interval between replacements.

### Reload hooks

A `before`/`after` hook runs per deploy, once for each certificate. When many certificates share the same reload command, for example a fleet of certificates all served by one nginx, that command runs once per certificate. A `reload` hook instead runs **once per `gibcert apply`/`gibcert renew`/`gibcert deploy` run**: identical reload commands are coalesced across certificates and `ech` blocks and executed a single time, after all of that run's deploys are in place.

```scfg
group web {
  account letsencrypt
  challenge http-01 {
    webroot /var/www/acme-challenge
  }
  deploy nginx {
    fullchain /etc/nginx/tls/{cert}/fullchain.pem
    key /etc/nginx/tls/{cert}/privkey.pem
  }
  reload "systemctl reload nginx"
}
```

`reload` can be set on a `group`, `certificate`, or `ech` block; grouped values are inherited and combined with the certificate's own. A reload command runs only if at least one deploy on a contributing certificate or ECH block changed this run, including when files were installed but the `after` hook failed. A no-op run reloads nothing. Queued reloads still run if `renew` stops because the state lock is busy. Because a reload is shared, it carries **no** per-certificate environment: it receives `GIBCERT_HOOK_API`, `GIBCERT_EVENT=reload`, and `GIBCERT_CHANGED_CERTS` (a comma-separated list of the certificates that triggered it), but none of the per-certificate `GIBCERT_CERT*`/path variables. Use a per-deploy `after` hook when you need that context.

Reload hooks always run on the machine running gibcert, including for targets that install on remote hosts. A `reload` is triggered when any of the certificate's local or remote deploys changed. To act on a remote host, use the target's `after` hook, which runs there.

## Remote Deployment

A `deploy` block can install on remote hosts over SSH by naming `host` blocks. Per-deploy `before`/`after` hooks of such a target run on the remote host. See [Remote deploy](remote-deploy.md) for setup, the unprivileged deploy user, and limitations.

## ECH (Encrypted Client Hello)

Top-level `ech` blocks manage TLS ECH HPKE keypairs, deploy them to local or remote frontends (such as NGINX 1.29.4+ `ssl_ech_file`), and publish `ECHConfigList` values in DNS `HTTPS` or `SVCB` records. See `contrib/examples/ech-nginx.scfg` and [Configuration Reference](configuration.md#ech) for a complete setup.

Preview and apply ECH alongside certificates:

```sh
gibcert check
gibcert plan
gibcert apply
```

Inspect, export, reconcile, or rotate ECH keys directly:

```sh
gibcert ech list
gibcert ech show edge
gibcert ech export --format rdata edge
gibcert ech reconcile --all
gibcert ech rotate edge
```

To respond to an ECH key compromise immediately without waiting for `rotate.grace-period`, pass `--purge-retiring`:

```sh
gibcert ech rotate --purge-retiring edge
```
