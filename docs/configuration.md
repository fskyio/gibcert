# Configuration Reference

gibcert uses the scfg configuration format. Blocks use braces, directives are whitespace separated, and values with spaces can be quoted.

```scfg
certificate example.com {
  names example.com www.example.com
}
```

## Includes

Use `include` at the top level to load another file, a glob, or a directory.

```scfg
include /etc/gibcert/conf.d/*.scfg
include sites
```

Relative includes are resolved from the directory of the including file. A directory include loads `*.scfg` files in sorted order. Include cycles are rejected.

## Durations

Most duration fields use Go duration syntax such as `30m`, `12h`, or `2160h`. gibcert also accepts an integer day suffix such as `30d` or `365d` for expiry-related fields.

## Built-in CA Profiles

These ACME CA profiles are available without a `ca` block:

| Name | Directory |
| --- | --- |
| `letsencrypt` | `https://acme-v02.api.letsencrypt.org/directory` |
| `letsencrypt-staging` | `https://acme-staging-v02.api.letsencrypt.org/directory` |
| `zerossl` | `https://acme.zerossl.com/v2/DV90` |
| `google` | `https://dv.acme-v02.api.pki.goog/directory` |
| `sslcom` | `https://acme.ssl.com/sslcom-dv/directory` |

A user-defined `ca` block with the same name overrides a built-in profile.

The `buypass` profile is deprecated. Buypass [stopped issuing TLS certificates](https://www.buypass.com/products/tls-ssl-certificates/discontinues-issuance-of-tls-ssl-certificates) in October 2025 and shut down its certificate status services in October 2026. gibcert still knows the name, so existing configs load and old state can be imported and inspected, but it does not try to issue from it: `gibcert check` prints a warning, and issuance fails or moves on to the next `failover` issuer. To migrate:

1. Replace `ca buypass` in certificates, accounts, and `failover` blocks with another CA. Except for Let's Encrypt, the built-in CAs need an `account` with `eab`.
2. Run `gibcert apply`. Certificates from Buypass are replaced.
3. Run `gibcert prune --accounts` to remove the unused `ca:buypass` account.

## Top-level Blocks

Top-level directives are:

- `include`
- `ca`
- `account`
- `provider`
- `challenge`
- `group`
- `host`
- `certificate`
- `ech`

Unknown top-level directives are rejected.

## `ca`

Defines or overrides a CA profile.

```scfg
ca private {
  type acme
  directory https://ca.example/acme/directory
}
```

```scfg
ca internal {
  type local
  common-name "example internal CA"
  valid-for 3650d
  key {
    type ecdsa
    curve p384
  }
}
```

Directives:

| Directive | Applies to | Description |
| --- | --- | --- |
| `type acme|local` | All | CA type. Default is `acme`. |
| `directory URL` | ACME | ACME directory URL. Required for custom ACME CAs. |
| `proxy URL` | ACME | Optional HTTP/HTTPS/SOCKS5/SOCKS5h proxy URL for ACME requests (for example `socks5h://127.0.0.1:9050` for Tor `.onion` CAs or private traffic). |
| `persist-identifier NAME` | ACME | CA identifier embedded in `dns-persist-01` standing records. Built in for `letsencrypt` and `letsencrypt-staging`. |
| `profile NAME` | ACME | Default ACME certificate profile to request. Individual certificates can override it. Advertised profiles are shown by `gibcert ca show`. |
| `common-name NAME` | Local | Subject common name for the local CA certificate. Default is `gibcert <name> local CA`. |
| `valid-for DURATION` | Local | Local CA certificate validity. Default is 10 years. |
| `key { ... }` | Local | Local CA key settings. |

ACME CAs cannot set `common-name`, `valid-for`, or `key`.

## `account`

Defines an ACME account.

```scfg
account letsencrypt {
  ca letsencrypt
  email admin@example.com
}
```

Directives:

| Directive | Description |
| --- | --- |
| `ca NAME` | ACME CA profile. If omitted, the account name is used as the CA name. |
| `email ADDRESS` | Optional ACME account email contact. |
| `proxy URL` | Optional proxy URL overriding the CA's `proxy` for this account (`http`, `https`, `socks5`, `socks5h`). |
| `eab { ... }` | Optional External Account Binding for new account registration. |

Accounts can only use ACME CA profiles. Local CA profiles do not use accounts.

Certificates can also use an ACME `ca` directly instead of an explicit `account`. In that case gibcert creates an implicit account named `ca:<ca-name>` with no email contact.

Account, CA, certificate, and ECH names are also used as directory names under the state directory. They must be single path components: empty names, `.`, `..`, and names containing `/` or `\` are rejected.

External Account Binding is configured on explicit accounts:

```scfg
account zerossl {
  ca zerossl
  email admin@example.com
  eab {
    kid "external-account-id"
    hmac-key {
      file /etc/gibcert/zerossl-eab-key
    }
  }
}
```

`eab` requires `kid` and `hmac-key`. `hmac-key` must contain exactly one of:

| Directive | Description |
| --- | --- |
| `file PATH` | Read the HMAC key from a file. Leading and trailing whitespace is ignored. |
| `value VALUE` | Inline HMAC key value. |
| `env NAME` | Read the HMAC key from an environment variable. |
| `command ARGV...` | Run a command without a shell and use stdout, minus trailing newlines. |
| `systemd-credential NAME` | Read `$CREDENTIALS_DIRECTORY/NAME`, for services using systemd credentials. |

EAB is used only when registering a new ACME account. After the account exists, normal renewals do not need the EAB key.

Rotate an existing account key with:

```sh
gibcert account rotate-key letsencrypt
```

For implicit ACME accounts created by `ca NAME` on a certificate, use `ca:<ca-name>` as the account name. Account key rotation uses the ACME account key rollover flow and archives the previous local key next to `account.key`. An interrupted rotation is safe to repeat; see [`gibcert account rotate-key`](cli-reference.md#gibcert-account-rotate-key-account).

## Top-level `challenge`

Defines a global ACME challenge default. Only `http-01` is supported at the top level.

```scfg
challenge http-01 {
  webroot /var/www/acme-challenge
}
```

```scfg
challenge http-01 {
  listen ":80"
}
```

Directives (exactly one of `webroot` or `listen` is required):

| Directive | Description |
| --- | --- |
| `webroot PATH` | Directory whose `.well-known/acme-challenge` child is served by an external web server. |
| `listen ADDR` | Bind address for gibcert's built-in standalone HTTP server. Use `:80` to bind all interfaces. |

## `provider`

Defines a DNS provider (used for DNS-01, `dns-persist-01`, TLSA, and ECH `HTTPS`/`SVCB` records).

```scfg
provider dynamic-dns {
  type dns
  driver rfc2136
  server 192.0.2.53
  zone example.com

  secret tsig-key {
    file /etc/gibcert/rfc2136.key
  }
}
```

Directives:

| Directive | Description |
| --- | --- |
| `type dns` | Provider type. Required. |
| `driver DRIVER` | DNS driver. Required. Supported values are `exec`, `manual`, `nsupdate`, `rfc2136`, `pdns`, and `powerdns`. |
| `propagation provider|tool` | Whether the provider handles DNS propagation waiting. Default is `tool`. The exec/gibdns driver requires `tool`. |
| `secret NAME { ... }` | Secret for provider use. |
| Other directives | Stored as driver-specific fields. |

Each `secret` must contain exactly one of:

| Directive | Description |
| --- | --- |
| `file PATH` | Secret is read by the driver or passed as a file path. |
| `value VALUE` | Secret value is stored directly in config. Prefer `file` for real credentials. |
| `env NAME` | Secret value is read from an environment variable. |
| `command ARGV...` | Command is run without a shell and stdout is used as the secret. Trailing newlines are removed. |
| `systemd-credential NAME` | Secret is read from `$CREDENTIALS_DIRECTORY/NAME`. Useful with systemd `LoadCredential=`. |

Command secrets time out after 10 seconds. For `file` and `systemd-credential` secrets, leading and trailing whitespace is ignored.

### DNS driver `manual`

Prompts the operator to create and later remove a TXT record. This is useful for testing and one-off issuance.

```scfg
provider manual {
  type dns
  driver manual
}
```

### DNS driver `exec`

Runs an external provider implementing the `gibdns/draft-02`
`exec-json` binding (with automatic fallback to `gibdns/draft-01`). This
replaces the pre-v0.2 `DNSREC_*` environment protocol without a compatibility
mode.

Official providers (Cloudflare, deSEC, Gcore) are listed in
[External DNS Providers](exec-dns-providers.md). Install the binary, then set
`command` to its path. Secret names come from the provider README.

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
```

A custom provider uses the same shape:

```scfg
provider custom-dns {
  type dns
  driver exec
  command /usr/local/bin/example-gibdns --profile production
  zone example.com
  api-url https://dns.example.net

  secret token {
    file /etc/gibcert/example-dns-token
  }
}
```

`command` is the complete argument vector. gibcert executes it directly without
a shell or an added method argument. If the first argument has no slash, it is
looked up on `PATH`:

```text
/usr/libexec/gibdns/gibdns-cloudflare
```

The provider reads one JSON request from stdin and writes one JSON response to
stdout. Diagnostic output goes to stderr. `present`, `cleanup`, `add-record`,
and `remove-record` configuration fields are rejected.

`zone` is the exact gibdns zone selector. It is optional when the provider
advertises zone discovery. Other provider fields are sent in `provider.config`
under their exact, case-sensitive names. A field with one argument becomes a
JSON string; multiple arguments become an array of strings.

All secret sources are resolved by gibcert and sent as strings in
`provider.secrets` through stdin. Secrets are omitted from capability requests
and are not placed in the provider environment.

The provider must implement `capabilities` and `rrset.patch` for the required
record types. It must either advertise concurrency-safe patching or support
`rrset.get` with `if_revision` and `if_absent`; otherwise gibcert rejects it.
Exec providers always use gibcert's propagation checker and cannot set
`propagation provider`.

See [External DNS Providers](exec-dns-providers.md) for the complete gibcert
binding, safety policy, and migration guidance.

### DNS drivers `rfc2136` and `nsupdate`

Use the `nsupdate` tool to add and remove TXT records. `rfc2136` and `nsupdate` are aliases.

```scfg
provider dynamic-dns {
  type dns
  driver rfc2136
  server 192.0.2.53
  zone example.com

  secret tsig-key {
    file /etc/gibcert/rfc2136.key
  }
}
```

Fields:

| Field | Description |
| --- | --- |
| `command PATH` | nsupdate executable. Default is `nsupdate`. |
| `server ADDRESS` | Optional nameserver passed in the nsupdate script. |
| `zone NAME` | Optional zone passed in the nsupdate script. |

The first secret with a `file` or `systemd-credential` source is passed to nsupdate with `-k`.

When `zone` is set, gibcert sends all TLSA changes of one step (publishing, or
removing stale records) as a single nsupdate message, which the server applies
atomically. Without `zone`, nsupdate picks the zone from the first update in a
message, so gibcert sends one message per record instead.

Both BIND's `nsupdate` (with a BIND-format TSIG keyfile) and Knot DNS's
`knsupdate` (`command knsupdate`, with Knot's `alg:name:secret` TSIG keyfile)
work against RFC 2136 servers such as Knot DNS. Unlike BIND `nsupdate`,
`knsupdate` requires an explicit `zone` field.

### DNS drivers `powerdns` and `pdns`

Use the PowerDNS authoritative HTTP API. `powerdns` and `pdns` are aliases.

```scfg
provider powerdns {
  type dns
  driver powerdns
  api-url https://ns.example.com
  server-id localhost
  ttl 60
  propagation provider

  secret api-key {
    file /etc/gibcert/powerdns-api-key
  }
}
```

Fields:

| Field | Description |
| --- | --- |
| `api-url URL` | Base PowerDNS API URL. Required. |
| `server-id ID` | PowerDNS server id. Default is `localhost`. |
| `ttl SECONDS` | TXT record TTL. Default is `60`. |

The zone is detected automatically by listing zones on the server and picking
the longest suffix match for the challenge FQDN, so one provider block can
cover any zone the API key has access to.

TLSA changes of one step are sent as one `PATCH` per zone, with one zone listing
and one zone read. Records of the same name and type are merged into a single
RRset replacement. If any name has no matching zone, nothing is changed.

Secrets:

| Secret | Description |
| --- | --- |
| `api-key` | PowerDNS API key. Required. |

## `group`

Defines a named bundle of certificate settings that one or more certificates
can inherit. Groups remove repetition when many certificates share the same
issuer, challenge, and deployment layout.

```scfg
group web {
  account letsencrypt

  challenge http-01 {
    webroot /var/www/acme-challenge
  }

  deploy nginx {
    fullchain /etc/nginx/tls/{cert}/fullchain.pem
    key /etc/nginx/tls/{cert}/privkey.pem
    after "systemctl reload nginx"
  }
}

certificate example.com {
  groups web
  names example.com www.example.com
}
```

A group may set any of these certificate settings: `account`, `ca`, `profile`,
`preferred-chain`, `valid-for`, `key`, `challenge`, `onion`, `renew`, `deploy`, and
`reload`. It cannot set `names`, and it cannot reference other groups.

A certificate inherits a group's settings via `groups NAME...`, listing one or
more groups. Resolution works as follows:

- **Scalars** (`account`/`ca`, `profile`, `preferred-chain`, `valid-for`,
  `key`, `challenge`, `onion`, `renew`): if the certificate sets the value it fully
  replaces the group's; otherwise the certificate inherits it. It is an error
  for two listed groups to set the same scalar: the certificate must resolve
  the ambiguity by setting it itself.
- **Deploys** are merged by name. A certificate `deploy` whose name matches an
  inherited one overrides only the fields it sets (including replacing `host`
  if set), leaving the rest inherited; a `deploy` with a new name is added
  alongside the inherited ones.
- **Reloads** from listed groups and the certificate itself are combined and
  deduplicated.

### Path templating

Deploy target paths (`cert`, `chain`, `fullchain`, `credential-list`, `key`,
`cert-der`, `key-der`) and `onion` paths (`hs-dir`, `secret-key.file`) may contain placeholders, which is what lets a single group write
per-certificate files:

| Placeholder | Expands to |
| --- | --- |
| `{cert}` | The certificate's block name. |
| `{name}` | The certificate's first subject name. |

Templating applies to every certificate's deploy paths, not just grouped ones.
Hook commands (`before`/`after`) and ownership fields are never templated, so
shell braces are left untouched. An unknown placeholder is a configuration
error.

## `certificate`

Defines one managed certificate.

```scfg
certificate example.com {
  account letsencrypt
  names example.com www.example.com

  challenge http-01 {
    webroot /var/www/acme-challenge
  }

  key {
    type ecdsa
    curve p384
    reuse
  }

  renew {
    before-expiry 30d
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

Directives:

| Directive | Description |
| --- | --- |
| `account NAME` | ACME account to use. Mutually exclusive with `ca`. |
| `ca NAME` | CA profile to use. For ACME CAs, gibcert uses an implicit account. For local CAs, gibcert signs locally. Mutually exclusive with `account`. |
| `groups NAME...` | Inherit settings from one or more `group` blocks. See [`group`](#group). |
| `requires NAME...` | Other certificates that must be processed first; this certificate is skipped if any of them fails. See [Dependencies](#dependencies). |
| `wants NAME...` | Other certificates that should be processed first, without gating. See [Dependencies](#dependencies). |
| `names NAME...` | Subject names. Required. The first name becomes the local CA leaf common name. An entry that parses as an IP address is requested as an IP identifier (RFC 8738); IP identifiers require `http-01` or `tls-alpn-01`. Tor v3 `.onion` names are requested under RFC 9799 and require `http-01`, `tls-alpn-01`, or `onion-csr-01` (wildcards require `onion-csr-01`; v2 `.onion` addresses are rejected for ACME). |
| `valid-for DURATION` | Local CA certificate validity. Default is 90 days. Only valid with a local CA. |
| `preferred-chain NAME` | Prefer an ACME certificate chain whose last certificate subject or issuer matches `NAME`, for example `ISRG Root X1`. |
| `profile NAME` | ACME certificate profile to request for this certificate. Overrides the profile set on the CA. |
| `key { ... }` | Certificate key settings. |
| `challenge TYPE { ... }` | ACME challenge settings. Required for ACME unless a global HTTP-01 challenge is configured. |
| `onion { ... }` | Tor hidden service key sources and optional in-band CAA records for ACME `.onion` certificates (RFC 9799). Required for `onion-csr-01` or in-band `onionCAA`. |
| `renew { ... }` | Renewal settings. |
| `deploy NAME { ... }` | Deployment target. Optional; without one, the certificate is still issued and stored under the state directory, but no files are written elsewhere. |
| `reload COMMAND` | Command run once per `apply`/`renew` run when any deploy on this certificate changed. Identical commands across certificates are coalesced. Repeatable. See [Reload hooks](usage.md#reload-hooks). |
| `tlsa { ... }` | Manage DANE TLSA records for the certificate. Optional. |
| `failover { ... }` | Alternate ACME issuers tried when the primary issuer cannot issue. Only valid for ACME certificates. |

`preferred-chain` is only valid for ACME certificates. If the default chain does not match, gibcert asks the ACME server for alternate chains and stores the first offered chain matching the configured name. Issuance fails if no offered chain matches. Changing it later selects another chain for the existing certificate; see [What a configuration change does](#what-a-configuration-change-does).

### Certificate `failover`

For ACME certificates, `failover` lists alternate issuers to try when the primary issuer (the certificate's `account` or `ca`) cannot issue (for example, during a CA outage, a rate-limit, or when the requested `profile` is unavailable).

```scfg
certificate example.com {
  account zerossl          # primary issuer
  names example.com www.example.com

  failover {
    ca letsencrypt         # implicit "ca:letsencrypt" account
    account google         # explicit account
  }

  challenge http-01 {
    webroot /var/www/acme-challenge
  }

  deploy nginx {
    fullchain /etc/nginx/tls/example.com/fullchain.pem
    key /etc/nginx/tls/example.com/privkey.pem
  }
}
```

Each line is one issuer, resolved exactly like a certificate's primary issuer: `account NAME` uses an explicit account, and `ca NAME` uses the CA's implicit `ca:<name>` account. The two forms can be mixed, and entries are tried top to bottom.

Behavior:

- The **primary issuer is always attempted first**; a failover is only reached when every preceding issuer fails. A healthy primary is never skipped, so gibcert returns to it automatically on the next run rather than staying on a backup.
- Failover triggers on **any** issuance failure (network/outage, rate-limit, or a failed order such as an unavailable profile).
- If every issuer fails, issuance fails and the error reports each issuer's failure.
- Each failover entry must reference an ACME account or ACME CA, must differ from the primary and from the other entries, and `failover` itself is only valid for ACME certificates.

### Dependencies

`requires` and `wants` express ordering between certificates, modelled on
systemd's `Requires=` and `Wants=`. Both make the named certificates run before
this one; `requires` additionally **gates**: if a required certificate fails or
is itself skipped during the run, this certificate is skipped (not issued and
not deployed). `wants` is advisory ordering only: a wanted certificate that
fails does not skip the dependent.

```scfg
certificate bundle.example.com {
  account letsencrypt
  names bundle.example.com

  requires leaf-a leaf-b   # both run first; skip me if either fails
  wants metrics.example.com

  challenge http-01 {
    webroot /var/www/acme-challenge
  }
}
```

Dependencies apply to the whole-config reconcilers `gibcert apply` and `gibcert
renew`, which process certificates in dependency order. They do not pull
dependencies into single-certificate commands such as `gibcert issue <name>`. In
`renew`, a required certificate that was not due counts as satisfied even if its
deploy or TLSA reconciliation fails this run (the error is reported and `renew`
exits 1); a required certificate that was due and fails issuance or its deploy
gates its dependents. In `apply`, a failed deploy of a required certificate
skips its dependents; a TLSA reconcile failure gates them only when it holds the
deploy back (see [`tlsa`](#tlsa)).

Each name must reference another certificate. A certificate cannot depend on
itself, list the same name twice, or list a name in both `requires` and `wants`,
and the dependency graph must be acyclic; all of these are reported by `gibcert
check`.

## `key`

Controls key generation for local CA keys and certificate keys.

```scfg
key {
  type ecdsa
  curve p384
  reuse
}
```

Directives:

| Directive | Description |
| --- | --- |
| `type ecdsa|rsa|mldsa44|mldsa65|mldsa87` | Key type. Default is `ecdsa`. `mldsa44`, `mldsa65`, and `mldsa87` generate FIPS 204 post-quantum ML-DSA keys. |
| `curve p256|p384` | ECDSA curve. Default is `p384`. Only valid for ECDSA. |
| `bits 2048|3072|4096` | RSA size. Default is `3072` when omitted. Only valid for RSA. |
| `reuse` | Reuse an existing certificate key on renewal when it matches the configured key type and parameters. Only valid for certificate keys. |

`reuse` is ignored when `gibcert issue --new-key` or `gibcert revoke --reissue` forces a new certificate key, and when a certificate revoked for `key-compromise` or with `--cert-key` is replaced.

## Certificate `challenge`

ACME certificates support `http-01`, `dns-01`, `tls-alpn-01`, `dns-persist-01`, and `onion-csr-01`.

```scfg
challenge http-01 {
  webroot /var/www/acme-challenge
}
```

```scfg
challenge http-01 {
  listen ":80"
}
```

```scfg
challenge tls-alpn-01 {
  listen ":443"
}
```

```scfg
challenge dns-01 {
  provider dynamic-dns
  propagation-timeout 120s
}
```

```scfg
challenge dns-01 {
  provider acme-dns-zone-creds
  alias-domain acme-alias.example
}
```

```scfg
challenge dns-01 {
  provider cloudflare
  provider desec example.net example.org
}
```

```scfg
challenge dns-persist-01 {
  provider dynamic-dns
}
```

Directives:

| Directive | Applies to | Description |
| --- | --- | --- |
| `webroot PATH` | `http-01` | Webroot for challenge files. Falls back to the global HTTP-01 webroot if omitted. |
| `listen ADDR` | `http-01`, `tls-alpn-01` | Bind address for gibcert's built-in standalone listener. Mutually exclusive with `webroot` for HTTP-01. Required for TLS-ALPN-01. |
| `provider NAME [DOMAIN...]` | `dns-01`, `dns-persist-01` | Repeatable. DNS provider name, optionally limited to the listed domains. See [Multiple DNS providers](#multiple-dns-providers). Required for `dns-01`; only used by `dns-persist-01` for the one-time install via `gibcert dns-persist install`. |
| `propagation-timeout DURATION` | `dns-01` | Maximum time for tool-managed DNS propagation checks. Default is `120s`. |
| `alias-fqdn FQDN` | `dns-01`, `dns-persist-01` | Place the TXT record at this exact FQDN instead of `_acme-challenge.<domain>`. Useful with acme-dns or a delegated alias zone. Mutually exclusive with `alias-domain`. |
| `alias-domain DOMAIN` | `dns-01`, `dns-persist-01` | Place the TXT record at `_acme-challenge.<domain>.<alias-domain>`. Per-domain unique record, useful when one alias zone serves many domains. Mutually exclusive with `alias-fqdn`. |

For DNS providers with `propagation provider`, gibcert assumes the provider waits for propagation. This mode is not available to exec/gibdns providers. For `manual`, the operator controls the wait. For other DNS providers, gibcert waits until authoritative nameservers return the expected TXT record or the propagation timeout expires.

### Multiple DNS providers

When a certificate covers zones hosted at different DNS providers, repeat `provider` and list the domains each one is responsible for:

```scfg
certificate example {
  account letsencrypt
  names example.com *.example.com www.example.net host.lab.example.com

  challenge dns-01 {
    provider cloudflare                      # every name not matched below
    provider desec example.net example.org
    provider internal-pdns lab.example.com   # delegated subzone
  }
}
```

- A domain covers itself and all of its subdomains. The longest matching domain wins, regardless of order, so `host.lab.example.com` uses `internal-pdns` above.
- A `provider` without domains is the default for names no other line covers. At most one is allowed.
- Domains are matched against the certificate names, not against the TXT record names. Wildcard names match by their base domain.
- For `dns-01`, every certificate name must be covered. Domains that match none of the names are allowed, so a [`group`](#group) can hold one table shared by many certificates.
- A domain can be listed only once per block. Wildcards, IP addresses, and `.onion` names are not accepted.
- `alias-fqdn` and `alias-domain` cannot be combined with more than one provider.

The [`tlsa`](#tlsa) block accepts the same syntax. An [`ech`](#ech) block uses one `dns` block per provider instead.

### Standalone listeners (`http-01` and `tls-alpn-01`)

`listen` makes gibcert bind a short-lived TCP listener during issuance instead of relying on an external web server. The listener is closed when the issuance attempt returns, whether it succeeds, fails, or is canceled. Binding `:80` or `:443` typically needs root or `CAP_NET_BIND_SERVICE`.

The TLS-ALPN-01 listener serves all authorizations in the issuance attempt. Each TLS handshake has a fixed 10-second read/write deadline, and at most 64 handshakes are admitted concurrently; excess connections are immediately closed. Cleanup force-closes active TLS transports and waits for their workers before issuance returns.

### DNS alias mode

CNAME `_acme-challenge.<your-domain>` to the alias target ahead of time, then point gibcert's DNS provider credentials at the alias zone. This keeps API tokens scoped to a separate delegated zone instead of your production DNS. `alias-fqdn` and `alias-domain` only change *where* the TXT record is published. Propagation checks still follow CNAMEs from the original `_acme-challenge.<domain>` record.

### `dns-persist-01`

`dns-persist-01` (IETF draft) replaces per-renewal TXT writes with a single standing TXT record at `_validation-persist.<domain>`. The record authorizes one ACME account at one CA to issue for the domain. Once installed, renewals do not modify DNS at all -- gibcert simply asks the CA to re-read the record.

Install the record once per domain using a configured DNS provider:

```sh
gibcert dns-persist install example.com-cert
```

Or print the records and publish them manually:

```sh
gibcert dns-persist install --print example.com-cert
```

Verify a standing record matches the expected CA and account:

```sh
gibcert dns-persist check example.com-cert
```

The CA identifier comes from the `persist-identifier` field on the `ca` block (built in for `letsencrypt` and `letsencrypt-staging`). During issuance, gibcert also honors `issuer-domain-names` and `accounturi` values from the CA's challenge object when the CA advertises them.

The standing record format is:

```
_validation-persist.example.com. IN TXT "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1234567890"
```

Wildcard identifiers require `policy=wildcard`:

```
_validation-persist.example.com. IN TXT "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1234567890; policy=wildcard"
```

During issuance, wildcard authorization is determined by the ACME authorization's `wildcard` flag, even when its identifier contains only the base domain (for example, `example.com`). The standing record is still looked up at the base domain or configured alias; only wildcard authorizations require the wildcard policy.

If you add `persistUntil` manually, use a base-10 UNIX timestamp. gibcert treats malformed or expired `persistUntil` values as non-matching during preflight checks.

This challenge is based on a draft IETF spec; record format and challenge name may change.

### `onion-csr-01` and `onion` (RFC 9799)

Tor v3 `.onion` certificates can be validated via `http-01`, `tls-alpn-01`, or `onion-csr-01` (RFC 9799). `dns-01` and `dns-persist-01` are forbidden for `.onion` names, and wildcard `.onion` names (`*.<v3>.onion`) require `onion-csr-01`.

`challenge onion-csr-01` takes no child directives; the hidden service identity key and optional in-band CAA records are configured in a sibling `onion { ... }` block on the certificate (or inherited from a `group`):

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
    caa 128 issue "test.acmeforonions.org;validationmethods=onion-csr-01"
  }
}
```

Directives inside `onion { ... }`:

| Directive | Description |
| --- | --- |
| `hs-dir PATH` | Repeatable. Absolute path to a Tor `HiddenServiceDir` containing `hs_ed25519_secret_key` (and optionally `hs_ed25519_public_key` and `hostname`, which are cross-checked when present). Supports `{cert}` and `{name}` templates. |
| `secret-key { ... }` | Repeatable. Load a hidden service key from `file`, `systemd-credential`, `command`, `env`, or `value` (supports Tor's 96-byte binary `hs_ed25519_secret_key` and PKCS#8 Ed25519 PEM). `file` supports `{cert}` and `{name}` templates. Useful with systemd `LoadCredential=` to avoid granting gibcert direct access to `/var/lib/tor/`. |
| `caa FLAGS TAG VALUE` | Repeatable. Optional in-band CAA record signed and submitted in the ACME finalize `onionCAA` payload (RFC 9799 section 6.4). Requires at least one `hs-dir` or `secret-key`. |

Each loaded key's canonical v3 `.onion` address is derived automatically from its Ed25519 public key and matched against the certificate's `.onion` names; `gibcert check` verifies readable static keys match every configured `.onion` root address.

When a CA advertises `inBandOnionCAARequired` in its directory metadata (or returns `onionCAARequired` at finalize) and an `onion` key is configured, gibcert automatically signs and sends `onionCAA` (with `caa: null` if no `caa` directives are configured). For `http-01` and `tls-alpn-01`, the `onion` block is optional unless in-band CAA is needed.

`gibcert check` surfaces non-fatal RFC 9799 section 8.9 privacy advisories for ACME `.onion` certificates (Certificate Transparency exposure, missing Tor proxy, shared accounts across distinct `.onion` services, account email contacts, and clearnet+`.onion` mixed certificates).

## `renew`

Controls when a certificate is considered due.

```scfg
renew {
  before-expiry 30d
}
```

Directives:

| Directive | Description |
| --- | --- |
| `before-expiry DURATION` | Renew when the local certificate expires within this duration. If unset, gibcert uses one third of the current certificate lifetime, capped at 30 days. |

The default renewal window is based on the stored leaf certificate's actual `notBefore` and `notAfter` values, so short-lived ACME profiles automatically renew on a shorter cadence. Set `before-expiry` to use an exact fixed window instead.

The renewal window does not delay configuration changes: added or removed SANs, a changed known issuer identity, or a changed configured key algorithm/size make a stored leaf due immediately. (For imported certificates, leaving `key` at its implicit default does not trigger immediate replacement; setting `key` explicitly does. For TLSA-managed certificates with published records, key-algorithm changes first stage and pre-publish a matching next key in DNS and wait for its TTL before rotating the certificate.) Configured names are compared as sets with the names recorded as requested when the stored leaf was issued (order, DNS case, and IP spellings are ignored; wildcards must match exactly), and the leaf must list each configured name; SANs the CA added on its own are ignored. Without such a record (imported certificates record their actual SANs; missing or stale metadata), the leaf's SAN set must equal the configured names. Known issuer identity includes type, account, CA, and directory. A configured failover issuer is also accepted, preventing repeated replacement after successful failover issuance; records written by v0.1.0 or v0.2.0 that name the primary account with a configured failover's CA and directory are accepted as that failover. Imported certificates and incomplete legacy metadata are not assumed to belong to the configured issuer; their SANs and validity are still checked. A configured local CA that is missing or unready also makes its certificate due. These rules are shared by `plan`, `apply`, `renew`, `list`, and `show`.

### What a configuration change does

These changes to a valid certificate take effect on the next `apply` or `renew`. `gibcert plan` shows them first.

| Changed setting | Effect |
| --- | --- |
| `names`; `account`, `ca`, or `failover` that no longer includes the issuer; `key` type or size | New certificate, as described above. |
| `profile` of the certificate, or of the CA if the certificate has none | New certificate. After a failover, the profile of the CA that issued the certificate counts, not that of the primary one. |
| `preferred-chain` | The certificate and its key stay. gibcert downloads the chains the CA offers for it, without a new order, and stores another one if the stored chain does not match. Without `preferred-chain` that is the CA's default chain. If no offered chain matches, the run fails, but the stored chain is kept and still deployed. |
| `valid-for` of a certificate from a local CA | New certificate. |
| `common-name`, `valid-for`, or `key` of a local CA | Nothing until the CA certificate is next created, because every client has to trust the new one. See [Local CA Notes](#local-ca-notes). |
| `renew`, `challenge`, `onion`, `key { reuse }` | No new certificate. The settings apply to the next renewal. |

gibcert compares `profile`, `preferred-chain`, and `valid-for` with what it recorded when it issued the certificate. Imported certificates and those issued before gibcert recorded these settings are left alone, so that upgrading does not replace anything. For them, a change takes effect with their next renewal, or right away with `gibcert issue`.

## `deploy`

Copies stored canonical material to service paths and optionally runs a hook.

```scfg
deploy nginx {
  cert /etc/nginx/tls/example.com/cert.pem
  chain /etc/nginx/tls/example.com/chain.pem
  fullchain /etc/nginx/tls/example.com/fullchain.pem
  key /etc/nginx/tls/example.com/privkey.pem
  owner root
  group www-data
  mode 0640
  before "systemctl stop nginx"
  after "systemctl start nginx"
}
```

Directives:

| Directive | Description |
| --- | --- |
| `host NAME...` | Install this target on the named `host` blocks instead of this machine. Repeatable. |
| `cert PATH` | Leaf certificate destination. |
| `chain PATH` | Issuer chain destination. |
| `fullchain PATH` | Leaf plus issuer chain destination. |
| `credential-list PATH` | PEM credential list destination, for TLS servers that support trust anchor IDs. Requires an ACME CA. See [Merkle Tree Certificates](usage.md#merkle-tree-certificates). |
| `key PATH` | Private key destination. |
| `cert-der PATH` | Leaf certificate destination in binary DER, for trust stores that expect DER. |
| `key-der PATH` | Private key destination in binary DER (the on-disk PKCS#8 encoding, unarmored). |
| `owner NAME` | Owner to set on deployed files. Requires privileges. |
| `group NAME` | Group to set on deployed files. Requires privileges. |
| `mode MODE` | File mode for deployed files, such as `0640`. Must be `0777` or lower. Targets containing a private key must not grant other access or execute permission. |
| `before COMMAND` | Command to run after all output files and attributes are staged, before replacement. Runs only when at least one file's content changes. Requires an `after` hook for recovery. Runs through the platform shell. |
| `after COMMAND` | Command to run after successful replacement, or to recover after the `before` hook ran and then failed, or after a completed rollback that followed a `before` hook run. Check `GIBCERT_EVENT`: `after-deploy` or `rollback-deploy`. Runs through the platform shell. |

At least one of `cert`, `chain`, `fullchain`, `credential-list`, `key`, `cert-der`, or `key-der` must be set. All deploy paths must be absolute and must not collide with any other output path in the configuration, including after path normalization. Absolute paths start with `/`; this also holds on Windows. The DER targets emit the same material as `cert` and `key` in binary DER form; `chain`/`fullchain` have no DER form because concatenated DER certificates are not a portable format.

By default, new certificate files are created with mode `0644` and new private key files are created with mode `0600`. Existing public-file modes are preserved when `mode` is omitted. Without an explicit `mode`, a private key inherits the existing key's mode minus other-access and execute bits, including when content is already current: `0640` and `0660` stay, `0644` and `0750` become `0640`, and gibcert warns when it narrows a mode. An explicit `mode` on a target containing `key` or `key-der` must not grant other access or execute permission; it applies to every file of the target, so put the key in its own target if certificates should be world-readable. On Windows, only the read-only bit of a mode is compared.

On Unix-like systems, replacement files preserve the destination's existing owner and group for any attribute omitted from the deploy block. Explicit `owner` or `group` changes only that attribute. First-time files retain process-created ownership unless overridden.

A private key inherits the existing file's owner, group, and mode only if that file is trusted: its directory is not writable by group or other, and the file is owned by the gibcert process user or by the directory's owner. Otherwise gibcert uses the process owner and group and mode `0600`, and warns; set `owner`, `group`, and `mode` explicitly. The check applies when `mode` is not explicit, or when gibcert runs as root and `owner` or `group` is not explicit. Explicit attributes always win. Directories with ACLs report the ACL mask as group bits.

Destinations are opened without following symbolic links and must be regular files. A local destination that is a symbolic link is not read through and nothing is inherited from it: it is replaced by a regular file (default or explicit mode, process ownership) with a warning, and counts as changed even if the link target had identical content. Rollback recreates the link with its original target; on Windows, that needs the privilege to create symbolic links. Remote hosts refuse symbolic-link destinations.

Each target stages every output, mode, and owner/group before running its `before` hook. Files are then replaced by individual atomic renames. Replaced regular files are kept as `.gibcert-backup-*` files, created owner-only (`0600`, gibcert process owner); they get their original attributes back only when rollback restores them. An installation failure rolls back earlier replacements. The `after` recovery hook runs with `GIBCERT_EVENT=rollback-deploy` only if the `before` hook ran (it is configured and at least one file's content changes), and then only when the `before` hook fails or when a rollback completes; `GIBCERT_CHANGED` lists the content-changed kinds. Rollback errors report retained backup paths and do not run recovery against a potentially mixed set. A failing `after` hook after deployment never triggers rollback. This protects against ordinary errors, not a process crash or a concurrent reader between renames; use stop/start hooks when a service must not read during replacement.

Only content differences are reported as changes. Ownership and mode are still reconciled when content is already current. Deployment metadata is saved only after the success hook completes. If that hook fails, the complete new file set remains installed, the target counts as changed (the certificate's `reload` commands run in that run), and the hook is retried by later runs without another reload.

If a hook exits but leaves a background process holding its output, gibcert waits at most 5 seconds, then continues with a warning and discards further output. This matters on remote hosts, where hook output is a pipe.

### Remote hosts

`host NAME...` installs the target on the named `host` blocks instead of this machine. It may be repeated; a target without `host` installs locally. See [Remote deploy](remote-deploy.md).

```scfg
deploy nginx {
  host web1 web2
  fullchain /etc/nginx/tls/example.com/fullchain.pem
  key /etc/nginx/tls/example.com/privkey.pem
  group ssl-cert
  mode 0640
  after "sudo -n systemctl reload nginx"
}
```

This example assumes an unprivileged login user that can write `/etc/nginx/tls/example.com`, a setgid directory owned by group `ssl-cert`, and a sudoers rule allowing the hook command. An unprivileged user cannot change the owner, so do not set `owner root` for such a login.

- Every named host must be defined by a top-level `host` block.
- `before` and `after` hooks of a target with `host` run on the remote host as the ssh login user, not on this machine. `reload` hooks always run locally. Remote hook output is printed to stderr prefixed with `HOST: `.
- Destination paths must be absolute POSIX-style paths (`/...`). `owner` and `group` are resolved on the remote host.
- In a `group`, a deploy's `host` list is replaced, not merged, by a certificate `deploy` of the same name that sets `host`.
- Path collision detection is per host: the same path on two different hosts, or on a host and locally, is not a collision.
- `renew` and `apply` contact a host only when its deploy records show something owed: a recorded failure, material not recorded as installed, or a changed `owner`, `group`, or `mode`. A host that already holds the current material is not contacted and may be offline. A host with a recorded failure is retried on every run until an attempt succeeds. `plan` never contacts hosts; it plans remote targets from the records.
- Changes made on the remote host itself are not detected by `renew` or `apply`. `gibcert deploy CERT` always contacts every selected host and repairs such drift.

## `host`

Defines a remote machine that deploy targets can install on over SSH. gibcert runs the system `ssh` binary with strict host key checking and no prompts, and starts `gibcert-receive` on the remote host. A `host` block that no deploy references is allowed.

```scfg
host web1 {
  address web1.example.net
  user gibdeploy
  port 22
  identity-file /etc/gibcert/deploy_ed25519
  known-hosts /etc/gibcert/known_hosts
  timeout 30s
  remote-command /usr/local/bin/gibcert-receive
}
```

| Directive | Description |
| --- | --- |
| `address HOST` | Host name or IP address passed to `ssh`. Required. Must not start with `-`. |
| `user NAME` | Login user on the remote host. |
| `port PORT` | SSH port. |
| `identity-file PATH` | SSH private key. Must be an absolute path. |
| `known-hosts PATH` | `known_hosts` file used to verify the host key. Must be an absolute path. |
| `timeout DURATION` | SSH connect timeout. Default `30s`. It does not limit the installation itself. |
| `remote-command PATH` | Command that runs `gibcert-receive` on the remote host. Default `gibcert-receive` (looked up on the remote `PATH`). May contain only `A-Za-z0-9_./+-`. |

Directives not set fall back to `ssh` defaults, including `~/.ssh/config`. Host key verification is strict and never prompts; add the key to the `known_hosts` file beforehand.

## `tlsa`

Manage DANE TLSA records for the certificate. gibcert publishes one TLSA record per `(port, name)` pair using DANE-EE pinning of the certificate public key, and rotates the key safely across renewals by always keeping a next-renewal key pre-published. Records are published under the certificate's DNS names by default (IP address names are skipped); the `names` directive selects the (sub)domains explicitly. A `tlsa` block without `names` on a certificate whose names are all IP addresses is a configuration error.

```scfg
certificate example.com {
  account letsencrypt
  names example.com www.example.com

  challenge dns-01 {
    provider powerdns
  }

  tlsa {
    provider powerdns
    port 443
    port 853/tcp
    ttl 3600
  }

  deploy nginx {
    fullchain /etc/nginx/tls/example.com/fullchain.pem
    key /etc/nginx/tls/example.com/privkey.pem
    after "systemctl reload nginx"
  }
}
```

Directives:

| Directive | Description |
| --- | --- |
| `provider NAME [DOMAIN...]` | Repeatable. DNS provider used to publish and remove TLSA records, optionally limited to the listed domains as described in [Multiple DNS providers](#multiple-dns-providers). Required, and every name that gets TLSA records must be covered. Must use a driver that supports persistent record edits: `exec`, `nsupdate`, `rfc2136`, `powerdns`, or `pdns`. |
| `port PORT[/PROTO]` | Repeatable. Port and transport for which TLSA records are published. Protocol defaults to `tcp`; `tcp`, `udp`, and `sctp` are accepted. |
| `names NAME...` | Base (sub)domains under which TLSA records are published, replacing the default of the certificate's names. Names are case-insensitive; wildcard names and IP addresses are rejected. When the configured names or ports change, `plan` reports it and `apply` or `renew` republishes the records and removes those left under owners that are no longer configured. |
| `ttl SECONDS` | TLSA record TTL. Default is `3600`. Must be less than the certificate renewal window so the next-renewal key has time to propagate. |
| `type USAGE SELECTOR MTYPE` | Certificate usage, selector, and matching type. Default is `3 1 1` (DANE-EE, SPKI, SHA-256). Only DANE-EE with SPKI selector is supported. Matching type 1 (SHA-256) or 2 (SHA-512) is accepted. |

To publish under owners other than the certificate's names, for example the mail exchangers that present this certificate on port 25, set `names` inside the `tlsa` block:

```scfg
  tlsa {
    provider powerdns
    port 25
    names mx1.example.com mx2.example.com
  }
```

When the names are hosted at different DNS providers, repeat `provider` with the domains each one serves:

```scfg
  tlsa {
    provider powerdns
    provider desec example.net
    port 443
  }
```

gibcert checks that every provider is usable before it publishes anything. If publication fails at one of them, the reconciliation fails as a whole and is retried on the next run, and the staged key does not start to mature until its records are published at all providers.

### How the rotation works

For a certificate with `tlsa { ... }`, gibcert maintains two private keys at all times:

- `privkey.pem`: the key in the currently issued certificate.
- `privkey-next.pem`: a pre-staged key whose TLSA fingerprint is already published in DNS.

On every issuance, gibcert ensures both keys' TLSA records are published at every configured `(port, name)` pair: the certificate's DNS names unless `names` is set. When a renewal is due and the staged next-key's TLSA has been published longer than `ttl`, gibcert issues the new certificate against the staged key, promotes it to `privkey.pem`, generates a new staged next-key, and publishes its TLSA. The retired key's TLSA is removed. Local CA certificates follow the same rotation.

Between renewals, `apply` and `renew` compare the owners gibcert last published with the configured `names` and ports. When they differ, when a current certificate has no published TLSA records yet, or when no published record covers the stored key (`stored key TLSA not published`, for example after a key rotation whose TLSA publication failed), gibcert republishes the records from the stored certificate and key and removes records left under owners that are no longer configured. Records left under IP address owners by earlier versions are removed. Other `tlsa` changes, such as `ttl` or `type`, take effect at the next issuance or with `gibcert tlsa reconcile <certificate>`.

gibcert remembers which provider published each record and removes stale records through it, even after the domain was dropped from the `tlsa` block. Keep the `provider` definition until that removal has run. If the definition is already gone, gibcert tries the provider now responsible for the name, if there is one. When the record still cannot be removed, gibcert logs a warning with the exact record to delete by hand and stops tracking it. After moving a domain to another provider, run `gibcert tlsa reconcile <certificate>` to publish its records there; the current records at the previous provider are not removed.

If this reconciliation fails, the error is reported and the run exits 1, but the stored material is still deployed, except when TLSA records are published and none covers the stored key: then the deploy is held back (`deploy skipped: the stored key has no published TLSA record`) until TLSA publication succeeds.

On the very first issuance for a TLSA-managed certificate, both records are published before the certificate is written to canonical storage, so DANE clients see the pin once the certificate is deployed.

If a DNS provider or network failure interrupts TLSA publishing after certificate material has been stored, run `gibcert tlsa reconcile <certificate>...` (or `gibcert tlsa reconcile --all`) to retry TLSA publication from the stored cert and key without creating a new ACME order.

`gibcert issue --new-key` and `gibcert revoke --reissue` bypass the pre-publish wait and generate a fresh key inline. DANE clients with cached records may fail until the old TLSA TTL expires.

### Supported DNS drivers

The `manual` driver does not implement persistent record edits and cannot be used as a TLSA provider. Use `exec`, `nsupdate`/`rfc2136`, or `powerdns`/`pdns`. See [External DNS Providers](exec-dns-providers.md) for the gibdns exec binding covering both ACME challenge TXT records and persistent record edits like TLSA.

## `ech`

Declares a managed TLS Encrypted Client Hello (ECH, RFC 9849) key set, its rotation policy, optional DNS `HTTPS`/`SVCB` publication targets, and local or remote deploy targets. ECH blocks are top-level because a single ECH key set often covers multiple virtual hosts and rotates on a much shorter cadence than X.509 certificates.

```scfg
ech edge {
  public-name public.example.com
  max-name-length 64

  key {
    kem x25519
    cipher-suite hkdf-sha256 aes-128-gcm
    cipher-suite hkdf-sha256 chacha20-poly1305
  }

  rotate {
    every 24h
    grace-period 2h
  }

  dns alias-target {
    provider cloudflare
    mode replace
    type https
    ttl 300
    priority 1
    target .
    alpn h3 h2
    names ech.example.com
  }

  deploy nginx {
    current /etc/nginx/ech/current.ech
    previous /etc/nginx/ech/previous.ech
    owner root
    group www-data
    mode 0640
  }

  reload "systemctl reload nginx"
}
```

Top-level directives inside `ech NAME { ... }`:

| Directive | Description |
| --- | --- |
| `public-name HOSTNAME` | Required. Outer SNI hostname encoded in the `ECHConfig` and presented during ECH `retry_configs` fallback. Wildcards and IP addresses are rejected. `gibcert check` warns if no configured `certificate` covers this hostname. |
| `max-name-length N` | Maximum inner SNI padding length in `1..255`. Default is `64`. |
| `key { ... }` | Optional HPKE key parameters. `kem` selects `x25519` (default), `p256`, `p384`, `mlkem768-x25519`, `mlkem768-p256`, `mlkem1024-p384`, `mlkem768`, or `mlkem1024`. `cipher-suite KDF AEAD` is repeatable (`hkdf-sha256`, `hkdf-sha384`, `hkdf-sha512` with `aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`); defaults to `hkdf-sha256/aes-256-gcm`, `hkdf-sha256/aes-128-gcm`, and `hkdf-sha256/chacha20-poly1305`. Post-quantum and hybrid ML-KEM keys cannot be deployed as RFC 9934 PEM (`current`/`previous`); use `json` or `config*` outputs. |
| `rotate { ... }` | Optional rotation schedule. `every DURATION` sets the rotation interval (default `24h`, minimum `1m`). `grace-period DURATION` sets how long a retired key stays deployed for decryption after DNS flips (default equal to `every`, minimum `1m`). |
| `dns NAME { ... }` | Optional, repeatable. Publishes the active `ECHConfigList` to DNS `HTTPS` or `SVCB` records. Omit all `dns` blocks for deploy-only management with `gibcert ech export`. |
| `deploy NAME { ... }` | Optional, repeatable. Installs rendered ECH files locally or on remote `host` entries. |
| `reload COMMAND` | Optional, repeatable. Coalesced local reload command. When a staged key is about to be published in DNS, `gibcert` flushes `reload` after deployment and before updating DNS; a reload failure holds back DNS publication. |

### `ech` `dns` block

| Directive | Description |
| --- | --- |
| `provider NAME` | Required. DNS provider name. `mode replace` supports `exec`, `powerdns`/`pdns`, and `rfc2136`/`nsupdate`. `mode patch` requires RRset reads and supports `exec` and `powerdns`/`pdns`. |
| `mode replace\|patch` | Ownership mode. Default is `replace`. In `replace` mode, gibcert owns the entire RRset and removes stale owners previously published by gibcert when dropped from config. In `patch` mode, gibcert reads the existing RRset, preserves all non-`ech` parameters (`alpn`, `ipv4hint`, `ipv6hint`, `port`, etc.), updates only `ech=` on ServiceMode (`priority > 0`) records using conditional `if_revision` retries, and refuses missing RRsets, AliasMode-only (`priority 0`) RRsets, or existing TTLs `>= rotate.grace-period`. |
| `type https\|svcb` | DNS record type. Default is `https`. |
| `scheme NAME` | Required when `type svcb` (for example `dns` or `smtp`). Rejected for `type https`. |
| `port N` | Service port in `1..65535`. Optional for `https` (default `443`; non-443 publishes under `_<port>._https.<name>`). Required for `svcb` (publishes under `_<port>._<scheme>.<name>`). |
| `ttl SECONDS` | Record TTL. Must be `< rotate.grace-period`. Default is `300` in `replace` mode; omitted in `patch` mode to preserve the existing RRset TTL. |
| `priority N` | `replace` mode only. ServiceMode priority in `1..65535` (default `1`). |
| `target NAME` | `replace` mode only. SvcTargetName (default `.`). |
| `alpn PROTO...` | `replace` mode only. Repeatable ALPN protocol IDs (for example `h3 h2`). |
| `no-default-alpn` | `replace` mode only. Sets the `no-default-alpn` SvcParam. |
| `ipv4hint ADDR...` | `replace` mode only. Repeatable IPv4 hint addresses. |
| `ipv6hint ADDR...` | `replace` mode only. Repeatable IPv6 hint addresses. |
| `names NAME...` | Required. One or more DNS owner names (no wildcards or IPs). Owner + record type combinations must be unique across all `ech` blocks. |

If another tool such as DNSControl or Terraform owns your apex `HTTPS` records, you can either use `mode patch` on those names or point them at a dedicated target with an RFC 9460 AliasMode record (`HTTPS 0 ech.example.com.`) and let gibcert own `ech.example.com` in `mode replace`.

### `ech` `deploy` block

| Directive | Description |
| --- | --- |
| `current PATH` | Private RFC 9934 `.ech` PEM file (PKCS#8 `PRIVATE KEY` + `ECHCONFIG`) for the active or newly staged key. Default mode `0600`. |
| `previous PATH` | Private RFC 9934 `.ech` PEM file for the retiring key during `grace-period`. When no retiring key exists (initial bootstrap or after grace-period purge), gibcert writes a fresh, never-published standby keypair so static server configs such as NGINX `ssl_ech_file` stay valid while expired keys are truly removed from disk and memory. Default mode `0600`. |
| `config PATH` | Public raw binary `ECHConfigList`. Default mode `0644`. |
| `config-pem PATH` | Public `ECHCONFIG` PEM file. Default mode `0644`. |
| `config-b64 PATH` | Public base64-encoded `ECHConfigList` with trailing newline. Default mode `0644`. |
| `json PATH` | Private structured JSON array containing active and retiring keys (matching Go `crypto/tls.EncryptedClientHelloKey`). Default mode `0600`. |
| `owner USER`, `group GROUP`, `mode OCTAL` | Same ownership and strict private-key mode rules (`mode & 0117 == 0` when `current`, `previous`, or `json` is set) as certificate `deploy` blocks. Destination paths are checked for per-host collisions across both `certificate` and `ech` blocks. |
| `before COMMAND`, `after COMMAND` | Per-deploy hooks, exporting `GIBCERT_ECH_CURRENT_PATH`, `GIBCERT_ECH_PREVIOUS_PATH`, `GIBCERT_ECH_CONFIG_PATH`, `GIBCERT_ECH_CONFIG_PEM_PATH`, `GIBCERT_ECH_CONFIG_B64_PATH`, and `GIBCERT_ECH_JSON_PATH` for configured destinations. |
| `host NAME...` | Optional remote deploy hosts (see [Remote Deploy](remote-deploy.md)). |

### How ECH rotation works

ECH uses **deploy-before-DNS** ordering (the inverse of DANE TLSA):

1. When bootstrapping, rotating (`rotate.every` elapsed or config changed), or forced via `gibcert ech rotate`, gibcert generates a staged keypair with a distinct 8-bit `config_id`.
2. gibcert deploys the staged key (in `current`) alongside the outgoing active key (in `previous`, or a fresh unpublished standby key on initial bootstrap) to every local and remote target, and runs any configured `reload` command.
3. If **any** local or remote deploy target or reload fails while a staged key is pending, gibcert **holds back DNS publication** and exits non-zero. The next run retries the failed target before advertising the staged key in DNS.
4. Once every target holds the staged key, gibcert publishes the new `ECHConfigList` in DNS, promotes `staged` to `active`, and moves the previous `active` key to `retiring` until `now + rotate.grace-period`.
5. Once `rotate.grace-period` elapses, the next `apply`, `renew`, or `ech reconcile` removes the retiring key from deployed files (writing a fresh unpublished standby key into `previous` if configured) and deletes its private key file from `<state>/ech/<name>/keys/`.

## Local CA Notes

Local CA profiles are stored under `cas/<name>` in the state directory. Use:

```sh
gibcert ca export internal
```

to export the local CA certificate for trust stores.

Local CA certificates are created on demand when a configured certificate needs them. If a local CA is missing, unreadable, or expired, gibcert creates or renews it and resigns dependent certificates.

Changing `common-name`, `valid-for`, or `key` of a `ca` block does not affect a CA certificate that already exists. To replace it, move `cas/<name>` out of the state directory and run `gibcert apply`. gibcert then creates a new CA certificate and re-signs every certificate that the old one signed. Export the new CA certificate to all trust stores: clients that only trust the old one reject the new certificates.
