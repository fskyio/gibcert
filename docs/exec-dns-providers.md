# External DNS Providers

gibcert does not embed every DNS API. Built-in drivers cover manual DNS, RFC
2136/nsupdate, and PowerDNS. For other services, install a
[gibdns](https://gitfield.org/gibdns/gibdns) provider binary and point the
`exec` driver at it.

The `exec` driver negotiates [`gibdns/draft-02`](https://gitfield.org/gibdns/gibdns)
over the `exec-json` binding and falls back automatically to `gibdns/draft-01`
when a provider responds with `unsupported_version`. The older `DNSREC_*`
environment protocol is not supported. Starting with gibcert v0.2, an exec
provider must implement `gibdns/draft-01` or `gibdns/draft-02`.

If you only need to issue certificates or publish ECH records with Cloudflare,
deSEC, or Gcore, use the operator steps below. Binding details for custom
providers follow after that.

## Official providers

Install one of these programs next to gibcert, then set `command` to its path.

| Provider | Service | Binary | TXT | TLSA | HTTPS / SVCB | Install |
| --- | --- | --- | --- | --- | --- | --- |
| [gibdns-cloudflare](https://gitfield.org/gibdns/gibdns-cloudflare) | Cloudflare DNS | `gibdns-cloudflare` | yes | yes | yes | [releases](https://gitfield.org/gibdns/gibdns-cloudflare/releases) |
| [gibdns-desec](https://gitfield.org/gibdns/gibdns-desec) | deSEC | `gibdns-desec` | yes | yes | yes | [releases](https://gitfield.org/gibdns/gibdns-desec/releases) |
| [gibdns-gcore](https://gitfield.org/gibdns/gibdns-gcore) | Gcore DNS | `gibdns-gcore` | yes | no | yes | [releases](https://gitfield.org/gibdns/gibdns-gcore/releases) |
| [gibdns-luadns](https://gitfield.org/gibdns/gibdns-luadns) | LuaDNS | `gibdns-luadns` | yes | yes | HTTPS | [releases](https://gitfield.org/gibdns/gibdns-luadns/releases) |
| [gibdns-porkbun](https://gitfield.org/gibdns/gibdns-porkbun) | Porkbun DNS | `gibdns-porkbun` | yes | yes | yes | [releases](https://gitfield.org/gibdns/gibdns-porkbun/releases) |

The live catalog is [gibdns PROVIDERS.md](https://gitfield.org/gibdns/gibdns/src/branch/main/docs/PROVIDERS.md).
Operator setup that is not gibcert-specific is in
[Using gibdns](https://gitfield.org/gibdns/gibdns/src/branch/main/docs/USING.md).

Linux packages (`.deb`, `.rpm`, `.apk`) install providers to
`/usr/libexec/gibdns`. From source, the default is `/usr/local/libexec/gibdns`:

```sh
make install PREFIX=/usr/local
```

The provider is not an interactive CLI and is intentionally not installed on
`PATH`. Confirm a Debian installation with `test -x
/usr/libexec/gibdns/gibdns-cloudflare`, then let gibcert invoke it. Use an
absolute path in `command`; source installs use
`/usr/local/libexec/gibdns/gibdns-cloudflare` instead.

## Install and configure (Cloudflare)

1. Install `gibdns-cloudflare` from its
   [releases](https://gitfield.org/gibdns/gibdns-cloudflare/releases) or
   with `make install PREFIX=/usr/local`.
2. Create a scoped Cloudflare API token with `Zone.DNS:Write` on the zone.
   Store it at `/etc/gibcert/cloudflare-token` with mode `0600`.
3. Declare the provider and certificate:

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

  deploy app {
    fullchain /etc/app/tls/example.com/fullchain.pem
    key /etc/app/tls/example.com/privkey.pem
  }
}
```

4. Run `gibcert check`, then `gibcert plan`, then `gibcert apply`.

Secret names come from the provider README, not from gibcert. Cloudflare uses
`api-token`, deSEC uses `token`, Gcore and LuaDNS use `api-key`, and Porkbun
uses `api-key` and `secret-api-key`. Copy the rest of the block from that
provider's README. A complete Cloudflare example is in
`contrib/examples/dns-cloudflare.scfg`.

`zone` is optional when the provider advertises `features.zone_discovery`
(the official providers do). Set it when you want an exact zone selector.

Gcore cannot publish TLSA. Use Cloudflare, deSEC, RFC 2136, or PowerDNS for
automatic DANE.

## Provider configuration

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

`command` is an argument vector. gibcert executes it directly, without a shell
and without adding a protocol-specific argument. In the example above the
exact command is:

```text
/usr/local/bin/example-gibdns --profile production
```

If the first argument has no slash, it is looked up on `PATH`. The same
command handles `capabilities`, `rrset.get`, and `rrset.patch` by reading the
request method from standard input. The legacy operation-specific `present`,
`cleanup`, `add-record`, and `remove-record` fields are rejected.

`zone`, when present, becomes the exact `params.zone` selector in RRset
requests. It is not sent as provider-specific configuration. Leave it out only
when the provider advertises `features.zone_discovery: true`.

All other provider fields become `provider.config` members using their exact,
case-sensitive scfg names:

- one argument becomes a JSON string;
- multiple arguments become an array of JSON strings; and
- field names are not uppercased or otherwise normalized.

For example:

```scfg
api-url https://dns.example.net
tags production certificates
```

becomes:

```json
{
  "provider": {
    "config": {
      "api-url": "https://dns.example.net",
      "tags": ["production", "certificates"]
    }
  }
}
```

gibcert's scfg representation currently supplies strings and arrays of strings.
A provider requiring another JSON configuration type cannot be configured
through this driver yet.

## Secrets

Provider secrets use the normal gibcert secret sources:

```scfg
secret token {
  file /etc/gibcert/example-dns-token
}

secret tenant {
  value example
}

secret api-key {
  env DNS_API_KEY
}

secret password {
  command pass show dns/password
}

secret service-token {
  systemd-credential dns-service-token
}
```

gibcert resolves every source before invoking the provider. The resulting
strings are sent in `provider.secrets` through standard input. File paths,
secret values, and protocol data are never exported through environment
variables. Capability requests omit `provider.secrets` entirely.

Secret names are case-sensitive and are not normalized. Send only credentials
needed by this provider and scope them to the necessary zones and record types
where the DNS service supports that.

## Required provider behavior

An exec provider must implement `capabilities` plus the mutation methods for the
features with which it will be used:

- `rrset.patch` on `TXT` for ACME DNS-01 and dns-persist-01 installation;
- `rrset.patch` on `TLSA` for automatic DANE publication;
- `rrset.replace` on `HTTPS` and/or `SVCB` for ECH `dns` blocks in `mode replace`;
- `rrset.get` and `rrset.replace` (with `if_revision` precondition support when
  advertised) on `HTTPS` and/or `SVCB` for ECH `dns` blocks in `mode patch`.

The provider may instead advertise the sole `record_types` value `"*"`.
gibcert then uses numeric `TYPE16`, `TYPE52`, `TYPE64`, or `TYPE65` keys and
RFC 3597 generic RDATA, as required by the wildcard capability.

gibcert requires safe updates to shared RRsets for `rrset.patch`. A provider can
satisfy this in one of two ways:

1. advertise `features.concurrent_safe_patch: true`; or
2. advertise `rrset.get` plus both `if_revision` and `if_absent` preconditions
   for `rrset.patch`.

In the second case, gibcert reads the RRset and issues a conditional patch. It
re-reads and recomputes after a conflict. A provider that offers neither safety
mechanism is rejected before mutation.

For DNS-01, gibcert patch-adds a quoted TXT RDATA value and later patch-removes
exactly that value. Other TXT members remain intact. No TTL is requested, so an
existing RRset keeps its TTL and the provider selects a TTL for a new RRset.

For TLSA publication, gibcert patch-adds the desired TLSA member with
`ttl_policy: exact`. Removal patches omit TTL so they cannot change the TTL of
remaining members.

For ECH publication, gibcert uses `rrset.replace` to set the target `HTTPS` or
`SVCB` RRset (preserving existing non-`ech` SvcParams and retrying on
`conflict` when `mode patch` is used). When the provider negotiates
`gibdns/draft-02` and advertises `rrset.batch`, gibcert batches multiple TLSA
patches or multiple ECH RRset replacements into `rrset.batch` requests up to
`constraints.maximum_batch_ops`. Otherwise gibcert sends one request per RRset.
The built-in `powerdns` and `rfc2136` drivers batch mutations natively; see
[configuration](configuration.md).

## Invocation and output

For every request, gibcert:

1. starts a fresh provider process;
2. writes one UTF-8 JSON request to standard input and closes it;
3. reads one UTF-8 JSON response from standard output; and
4. collects standard error separately as bounded diagnostic output.

Stdout must contain only the protocol response. Logs and progress messages go
to stderr and must never contain secrets. gibcert validates duplicate JSON
members, UTF-8 and Unicode scalar values, protocol version, request ID,
method-specific results, and exit-status consistency.

The binding uses the exit statuses defined by gibdns:

- `0`: valid success response;
- `1`: valid provider error response;
- `2`: no valid request envelope was available.

Other statuses and malformed or contradictory responses are binding failures.
gibcert bounds provider runtime and output, terminates timed-out process groups
where the platform permits, and redacts known secret values from diagnostics.

## DNS propagation

Gibdns success means the provider control plane accepted the resulting RRset.
It does not mean the record has propagated to authoritative nameservers.

For DNS-01, gibcert performs its existing authoritative propagation check after
the patch succeeds. Exec providers cannot use `propagation provider`. Set the
challenge's `propagation-timeout` to `0s` only when deliberately skipping the
check, such as with an ACME test server that does not query DNS.

## Migration from the pre-v0.2 exec protocol

There is no compatibility mode. Replace an old DNSREC hook or place a separate
gibdns adapter in front of it. In the gibcert configuration:

- keep `driver exec`;
- point `command` at the gibdns provider and include fixed arguments normally;
- remove operation-specific shell fields;
- remove `propagation provider`; and
- use the provider's exact gibdns configuration and secret names.

An old hook presented with a v0.2 request will fail because it receives JSON on
stdin, no operation argument, and no `DNSREC_*` variables.
