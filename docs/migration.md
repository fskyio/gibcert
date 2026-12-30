# Migration Guide

This guide walks through switching to gibcert from another ACME client or
certificate manager: what to check before you start, how to import existing
ACME accounts and certificates, how to wire them into `gibcert.scfg`, how to
cut over renewal, and how to roll back.

gibcert has dedicated importers for **Certbot**, **acme.sh**, **Caddy** (and
other CertMagic-based tools), **lego**, **dehydrated**, and **uacme**. Every
other client can be migrated manually through `gibcert import account` and
`gibcert import pem`.

If you are still deciding whether gibcert is the right fit, start with
[Comparison and fit](comparison.md). For the complete `import` flag reference,
see the [CLI reference](cli-reference.md).

## What importing does

`gibcert import` copies ACME accounts and certificate material from the source
client's state directory into gibcert's canonical state:

- **Accounts** are stored under `<state-dir>/accounts/<name>/` as
  `account.key` (PKCS#8 PEM) and `account.json`, with mode `0700` directories
  and mode `0600` files. Account keys may be PEM (PKCS#8, PKCS#1, or SEC1 EC)
  or RFC 7517 JWK JSON, using RSA or ECDSA.
- **Certificates** are stored under `<state-dir>/certs/<name>/` with the
  private key, fullchain, and metadata that records the serial number,
  validity, expiry, and (when the account key was also imported) the linked
  account, so `gibcert revoke` and `gibcert prune` recognise the relationship.
  Without the account, `gibcert revoke --cert-key` can still revoke them.

Importing never modifies the source directory. It also never edits your
configuration file: with `--print-config`, gibcert prints starter `account`
and `certificate` blocks to stdout for you to review and paste in yourself.
The printed blocks never contain secrets.

Accounts the source client records as deactivated or revoked are skipped
unless `--force` is passed. `--force` is also what overwrites existing
canonical state, archiving the prior key first.

## The migration workflow

Every migration follows the same six steps, regardless of client. The
client-specific sections below fill in the details for each supported client.

### 1. Inventory the source

Point gibcert at the source client's state directory with `--dry-run` to see
what would be imported, and `--print-config` to get starter config blocks:

```sh
gibcert import --dry-run --print-config /etc/letsencrypt
```

gibcert auto-detects the client layout. You can also name it explicitly
(`gibcert import certbot /etc/letsencrypt`). The report lists the detected
client, every account and certificate it found, what it plans to skip (such
as deactivated accounts), and the names it will store them under.

Account names are resolved in this order: an explicit `--map` or `--name`
override, a match in `--config` by ACME directory URL, then the matching
built-in CA profile name (such as `letsencrypt`) or a sanitized CA hostname,
with a suffix when several accounts share a CA. If the report shows an
`ambiguous config match`, pick a name explicitly with `--map`.

Use `--only` or `--except` to select or skip individual items when you do not
want everything.

### 2. Import

Run the import for real. `--verify` is recommended: it performs a read-only
RFC 8555 `onlyReturnExisting` lookup at each account's CA to confirm the
account is still valid and to recover missing account URLs and emails. It
never registers a new account, so it is safe even for EAB-bound accounts.
Without `--verify`, the import is fully offline.

```sh
gibcert import --verify --print-config /etc/letsencrypt
```

Keep the `--print-config` output; you will use it in the next step.

### 3. Wire up the configuration

Review the printed starter blocks and paste them into `gibcert.scfg`. The
generated `certificate` blocks include a `# TODO` reminder: you must add the
`challenge` settings (HTTP-01 or DNS-01) and any `deploy` targets yourself,
because the source client's hook configuration does not transfer. The
[Configuration reference](configuration.md) covers every challenge and deploy
directive; the [Usage guide](usage.md) shows complete working configs.

The importer detects accounts and certificates your config already defines
and only lists them in a comment, so re-running an import against an
existing config is safe.

### 4. Validate

```sh
gibcert check
gibcert plan
```

`check` validates the config; `plan` shows pending actions. Imported
certificates already exist in state, so plan lists their deploy targets but no
issuance until they are due for renewal. If an imported account has no recorded
URL yet (for example after an offline import), plan reports an account lookup.
`apply` performs it before any issuance and registers the key only if the CA
does not know it.

### 5. Cut over

Only after the config validates:

1. Disable the old client's renewal mechanism so the two tools do not fight
   over the same certificates. The client sections below name the usual
   culprits (systemd timers, cron entries).
2. Install gibcert's renewal timer. See [Systemd setup](systemd.md) for the
   shipped `gibcert.timer` and the two-phase privilege-separated variant.
3. Run the first managed renewal or apply:

```sh
gibcert apply
```

Deploy targets from step 3 now own writing certificate files and running
reload commands.

### 6. Roll back

Nothing about the migration is destructive to the source: the old client's
state directory is intact and its accounts still exist at the CA. To roll
back, re-enable the old client's timer and stop gibcert's.

If you also want gibcert to forget the imported items, remove their blocks from
`gibcert.scfg`, preview what would be deleted, and then prune:

```sh
gibcert prune --certs --accounts --include-valid --dry-run
gibcert prune --certs --accounts --include-valid
```

Without `--include-valid`, prune keeps certificates that have not expired and
the accounts they use. Prune only deletes local state and does not revoke
certificates. Do not add `--deactivate`: it deactivates the accounts at the CA,
and the old client still needs them. Prune refuses to run when the config
declares no certificates or ECH blocks, so if gibcert manages nothing else,
delete its state directory instead. See the [CLI reference](cli-reference.md)
for prune's dependency handling.

## Certbot

Certbot state lives under `/etc/letsencrypt`:

- `accounts/` holds ACME accounts as JWK `private_key.json` with
  `regr.json` and `meta.json`.
- `renewal/<name>.conf` links each certificate to its account and CA server.
- `live/<name>/` holds the issued private keys and chains.

```sh
gibcert import --dry-run --print-config /etc/letsencrypt
gibcert import --verify --print-config /etc/letsencrypt
```

Notes:

- The renewal configs let gibcert link certificates to their accounts, so
  `revoke` and `prune` see the full relationship. Staging accounts and
  certificates keep their staging directory URL and stay clearly separated
  from production accounts.
- Certbot deploy hooks (`--deploy-hook`, `renewalparams` in the renewal
  configs) do not transfer. Rebuild them as gibcert `deploy` targets that
  write the same files, plus `reload` hooks for the service restart.
- Cut over by disabling `certbot.timer` (and `certbot.service`) or the
  `/etc/cron.d/certbot` entry, then install the gibcert timer.

## acme.sh

acme.sh keeps everything under its home directory, `~/.acme.sh` by default
(often `/root/.acme.sh`). Accounts live in `ca/` (plus a legacy root
`account.key`), and each domain has a directory such as `example.com/` or
`example.com_ecc/` for ECC certificates. ECC names import as
`example.com-ecc`, keeping them distinct from any RSA certificate for the
same name.

```sh
gibcert import --dry-run --print-config ~/.acme.sh
gibcert import --verify --print-config ~/.acme.sh
```

Notes:

- acme.sh's `--install-cert` destinations (`--key-file`, `--fullchain-file`,
  `--reloadcmd`) become gibcert `deploy` targets with a `reload` hook.
- DNS API credentials that acme.sh reads from its `account.conf` do not
  transfer. Configure the equivalent as a gibdns `exec` provider; see
  [External DNS providers](exec-dns-providers.md).
- Cut over by removing acme.sh's cron entry (it installs one automatically),
  then install the gibcert timer.

## Caddy and CertMagic

Caddy stores ACME state in CertMagic's storage directory. On distro packages
this is typically `/var/lib/caddy/.local/share/caddy`; for other setups it
is under the service user's `$XDG_DATA_HOME/caddy`. It contains
`acme/<ca-slug>/users/<user>/` (account keys and JSON) and
`certificates/<ca-slug>/<domain>/` (certificates and keys).

```sh
gibcert import --dry-run --print-config /var/lib/caddy/.local/share/caddy
gibcert import --verify --print-config /var/lib/caddy/.local/share/caddy
```

Notes:

- Certificates issued by Caddy's internal CA are imported without an ACME
  account.
- Public CAs such as Let's Encrypt are recognised from the storage path. The
  directory URL of a custom CA is read from the certificate metadata
  (`<domain>.json`), which Caddy 2.6 and older do not record. If the report
  shows an account or certificate without a `directory`, pass
  `--directory URL`. The URL applies to every item without one, so with several
  custom CAs, import each CA separately with `--only`.
- Any other tool embedding CertMagic and using its default storage layout
  (the same `acme/` and `certificates/` trees) can be imported the same way
  with `gibcert import caddy <storage-dir>`.
- Cut over carefully: Caddy keeps renewing and reloading certificates it
  manages itself. Either point its `tls` directive at the files gibcert
  deploys, or remove the migrated names from Caddy's automation so gibcert's
  deployed files are the ones being served.

## lego

lego keeps state in its working directory, `.lego` by default (or
`$LEGO_PATH`). Accounts live under `accounts/<server>/<user>/` and
certificates under `certificates/`. Both lego v4 and v5 layouts are
supported; v4 stores account keys under a `keys/` subdirectory, v5 directly
beside the account JSON.

```sh
gibcert import --dry-run --print-config ~/.lego
gibcert import --verify --print-config ~/.lego
```

Notes:

- lego's DNS provider credentials (environment variables or its config) do
  not transfer. Configure the equivalent as a gibdns `exec` provider; see
  [External DNS providers](exec-dns-providers.md).
- Cut over by disabling whatever cron job or systemd timer runs
  `lego ... renew` (v4) or `lego run` (v5), then install the gibcert timer.

## dehydrated

dehydrated keeps accounts under `accounts/<base64url-ca>/` and certificates
under `certs/<alias>/` in its base directory. That is the `BASEDIR` set in its
`config`, or else the directory containing `config`, commonly
`/etc/dehydrated`. The Debian and Ubuntu packages set it to
`/var/lib/dehydrated`.

```sh
gibcert import --dry-run --print-config /etc/dehydrated
gibcert import --verify --print-config /etc/dehydrated
```

Notes:

- gibcert reads the CA of the certificates from a `config` in the directory you
  pass. If yours is elsewhere, as on Debian and Ubuntu, and the report shows
  certificates without an account, pass `--ca NAME` or `--directory URL`.
- Certificate names come from the `certs/<alias>/` directory names, which
  dehydrated derives from `domains.txt` aliases, so the names you manage in
  gibcert match the aliases you already know.
- dehydrated's `hook.sh` (deploying certificates, reloading services) does
  not transfer. Rebuild the deploy steps as gibcert `deploy` targets with
  `reload` hooks.
- Cut over by removing dehydrated's cron entry, then install the gibcert
  timer.

## uacme

uacme stores the account key in `private/key.pem` and certificates as
`<domain>/cert.pem` with `private/<domain>/key.pem`, under `/etc/ssl/uacme`
by default. uacme does not persist the ACME directory URL, so pass `--ca`
(or `--directory` for a custom CA). `--verify` then recovers the account URL
from the CA.

```sh
gibcert import --dry-run --print-config --ca letsencrypt /etc/ssl/uacme
gibcert import --verify --print-config --ca letsencrypt /etc/ssl/uacme
```

Notes:

- uacme hook scripts, such as the `uacme.sh` shipped with it, do not transfer.
  Rebuild deploy steps as gibcert `deploy` targets; DNS challenge scripts
  become gibdns `exec` providers.
- Cut over by disabling the cron job or systemd timer that runs uacme
  renewals, then install the gibcert timer.

## Clients without an importer

Any other ACME client can be migrated with the two file-level importers:

- `gibcert import account` imports a single ACME account key (PEM, or JWK
  JSON as used by Certbot). This is the path for clients like OpenBSD
  `acme-client` or for account backups.
- `gibcert import pem` (alias `import cert`) imports explicit certificate
  files: a leaf key plus `--fullchain`, or `--cert` with an optional
  `--chain`.

```sh
gibcert import account --name letsencrypt --key account.key --ca letsencrypt --verify
gibcert import pem --name example.com --key privkey.pem --fullchain fullchain.pem --account letsencrypt --ca letsencrypt
```

Both accept `--print-config` and `--dry-run`, and both record the CA given with
`--ca` or `--directory`. `import pem --account` also links the certificate to
its account, so `revoke` and `prune` stay accurate. The
[CLI reference](cli-reference.md) lists every flag.

Common cases:

- **OpenBSD `acme-client`**: import the file named by `account key` in
  `/etc/acme-client.conf` (`/etc/acme/letsencrypt-privkey.pem` in the example
  config), then either import each certificate with `import pem` or simply let
  gibcert re-issue them fresh.
- **Traefik**: stores everything base64-encoded in `acme.json`, under the name
  of each certificate resolver. Certificates and their keys are PEM, but the
  account key is DER and has to be converted:

  ```sh
  umask 077
  jq -r '."myresolver".Account.PrivateKey' acme.json | base64 -d | openssl rsa -inform DER -out account.key
  jq -r '."myresolver".Certificates[] | select(.domain.main == "example.com") | .key' acme.json | base64 -d > privkey.pem
  jq -r '."myresolver".Certificates[] | select(.domain.main == "example.com") | .certificate' acme.json | base64 -d > fullchain.pem
  ```

  Then import the files with `import account` and `import pem`, or re-issue
  fresh.
- **win-acme**: re-issue fresh. It encrypts its account key by default and
  stores certificates in the Windows certificate store. Only certificates
  written by its PEM files store can be imported, with `import pem`.
- **getssl**: keeps PEM state in its working directory. Import with
  `import pem`; import the account key with `import account` if you want to
  keep the existing registration.

Re-issuing fresh is often simpler than importing: add the `certificate`
blocks to `gibcert.scfg` and run `gibcert apply` while the old client's
certificate is still deployed and serving. The new certificate replaces the
old one at the deploy targets on the first successful run. Importing
instead keeps the existing ACME account and avoids issuance today, at the
cost of a few extra manual steps.

## After the migration

- Verify the results with `gibcert account list`, `gibcert account show
  <name>`, and `gibcert show <certificate>`.
- Run one full `gibcert renew` under the timer before removing anything
  belonging to the old client.
- Keep the old client's state directory around as a backup. Importing never
  deletes it, and neither does uninstalling the old client if you archive
  its state first.
- Multi-host deployments, DNS-01 with external providers, and hardened
  systemd units are covered in [Remote deploy](remote-deploy.md),
  [External DNS providers](exec-dns-providers.md), and
  [Systemd setup](systemd.md).
