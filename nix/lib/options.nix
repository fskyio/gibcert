# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 FSKY <development@fsky.io>
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Shared Nix module-system option definitions for gibcert.scfg.
#
# Used by standalone lib.mkConfigFile as well as the NixOS, Home Manager,
# and nix-darwin modules so the configuration schema stays consistent across
# every platform and serves as a clear reference for future Guix records.
{
  lib,
  enableSystemdCredentials ? false,
  enableReloadServices ? false,
}:

let
  inherit (lib) mkOption types;

  # Secret source block used by providers, EAB HMAC keys, and onion secret keys.
  # File paths intentionally use types.str (not types.path) so runtime secret
  # paths are never copied into the world-readable Nix store.
  secretSourceSubmodule = types.submodule {
    options = {
      file = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/run/secrets/cloudflare-token";
        description = ''
          Runtime path to a file containing the secret. Leading and trailing
          whitespace is ignored. Use a string path (not a Nix path literal) so
          the secret is never copied into the Nix store.
        '';
      };

      systemdCredential = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "powerdns-api-key";
        description = ''
          Name of a systemd credential read from `$CREDENTIALS_DIRECTORY/<name>`.
        '';
      };

      env = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "DNS_API_KEY";
        description = ''
          Name of an environment variable containing the secret value.
        '';
      };

      command = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        example = [
          "pass"
          "show"
          "dns/api-key"
        ];
        description = ''
          Argument vector executed directly without a shell; stdout (minus
          trailing newlines) is used as the secret value.
        '';
      };

      value = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          Inline value stored directly in the generated gibcert.scfg.
          WARNING: Nix-generated config files live in the world-readable Nix
          store; only use `value` for non-sensitive identifiers (such as a
          provider tenant name) or tests.
        '';
      };
    }
    // lib.optionalAttrs enableSystemdCredentials {
      credentialFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/run/secrets/cloudflare-token";
        description = ''
          NixOS convenience option: attaches `LoadCredential=<name>:<path>` to
          the gibcert issuer systemd unit (never the deployer unit in two-phase
          mode) and emits `systemd-credential <name>` in gibcert.scfg. Keeps
          secret contents out of the Nix store while letting an unprivileged
          issuer unit read root-owned secret files (such as sops-nix or agenix).
        '';
      };
    };
  };

  mkKeySubmodule =
    { allowReuse }:
    types.submodule {
      options = {
        type = mkOption {
          type = types.nullOr (
            types.enum [
              "ecdsa"
              "rsa"
              "mldsa44"
              "mldsa65"
              "mldsa87"
            ]
          );
          default = null;
          description = "Key algorithm. Defaults to `ecdsa` when omitted.";
        };

        curve = mkOption {
          type = types.nullOr (
            types.enum [
              "p256"
              "p384"
            ]
          );
          default = null;
          description = "ECDSA curve (`p256` or `p384`). Only valid for ECDSA keys.";
        };

        bits = mkOption {
          type = types.nullOr (
            types.enum [
              2048
              3072
              4096
            ]
          );
          default = null;
          description = "RSA key size in bits (`2048`, `3072`, or `4096`). Only valid for RSA keys.";
        };
      }
      // lib.optionalAttrs allowReuse {
        reuse = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Reuse an existing certificate private key on renewal when it
            matches the configured key type and parameters.
          '';
        };
      };
    };

  # Accepts either a single provider name string ("cloudflare") or an attribute
  # set mapping provider names to lists of domains they cover (empty list = default).
  providerRoutesType = types.nullOr (
    types.coercedTo types.str (p: { ${p} = [ ]; }) (types.attrsOf (types.listOf types.str))
  );

  challengeSubmodule = types.submodule {
    options = {
      type = mkOption {
        type = types.enum [
          "http-01"
          "dns-01"
          "tls-alpn-01"
          "dns-persist-01"
          "onion-csr-01"
        ];
        description = "ACME challenge type.";
      };

      webroot = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/www/acme-challenge";
        description = "Webroot directory for `http-01` challenge files.";
      };

      listen = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = ":80";
        description = "Bind address for gibcert's built-in standalone `http-01` or `tls-alpn-01` listener.";
      };

      providers = mkOption {
        type = providerRoutesType;
        default = null;
        example = {
          cloudflare = [ ];
          desec = [
            "example.net"
            "example.org"
          ];
        };
        description = ''
          DNS provider(s) for `dns-01` or `dns-persist-01`. Pass either a single
          provider name string or an attribute set mapping provider names to
          lists of covered domains (an empty list designates the default route).
        '';
      };

      propagationTimeout = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "120s";
        description = "Maximum duration for tool-managed DNS-01 propagation checks.";
      };

      aliasFqdn = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "alias.example.net";
        description = "Exact FQDN where DNS challenge TXT records are published.";
      };

      aliasDomain = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "acme-alias.example";
        description = "Delegated alias zone suffix for `_acme-challenge.<domain>.<aliasDomain>`.";
      };
    };
  };

  onionCaaSubmodule = types.submodule {
    options = {
      flags = mkOption {
        type = types.ints.between 0 255;
        default = 0;
        example = 128;
        description = "CAA flags byte (`0..255`).";
      };

      tag = mkOption {
        type = types.str;
        example = "issue";
        description = "CAA property tag (ASCII alphanumeric).";
      };

      value = mkOption {
        type = types.str;
        example = "ca.example;validationmethods=onion-csr-01";
        description = "CAA property value.";
      };
    };
  };

  onionSubmodule = types.submodule {
    options = {
      hsDirs = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "/var/lib/tor/my-onion" ];
        description = ''
          Absolute paths to Tor `HiddenServiceDir` directories containing
          `hs_ed25519_secret_key`. Supports `{cert}` and `{name}` templates.
        '';
      };

      secretKeys = mkOption {
        type = types.listOf secretSourceSubmodule;
        default = [ ];
        description = ''
          Tor hidden service Ed25519 key sources (96-byte Tor binary format or
          PKCS#8 PEM). Supports `{cert}` and `{name}` templates in `file`.
        '';
      };

      caa = mkOption {
        type = types.listOf onionCaaSubmodule;
        default = [ ];
        description = "Optional in-band CAA records signed into the ACME `onionCAA` payload (RFC 9799).";
      };
    };
  };

  renewSubmodule = types.submodule {
    options = {
      beforeExpiry = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "30d";
        description = ''
          Fixed renewal window before expiry (e.g. `30d` or `720h`). When unset,
          gibcert uses one third of the certificate lifetime capped at 30 days.
        '';
      };
    };
  };

  certDeploySubmodule = types.submodule {
    options = {
      hosts = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Remote host block names to deploy to over SSH. Empty installs locally.";
      };

      cert = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Leaf certificate PEM destination path. Supports `{cert}` and `{name}`.";
      };

      chain = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Issuer chain PEM destination path. Supports `{cert}` and `{name}`.";
      };

      fullchain = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Fullchain (leaf + chain) PEM destination path. Supports `{cert}` and `{name}`.";
      };

      credentialList = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "PEM credential list destination path, for TLS servers that support trust anchor IDs. Requires an ACME CA. Supports `{cert}` and `{name}`.";
      };

      key = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Private key PEM destination path. Supports `{cert}` and `{name}`.";
      };

      certDer = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Leaf certificate binary DER destination path. Supports `{cert}` and `{name}`.";
      };

      keyDer = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Private key binary PKCS#8 DER destination path. Supports `{cert}` and `{name}`.";
      };

      owner = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "File owner name applied to deployed files.";
      };

      group = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "File group name applied to deployed files.";
      };

      mode = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "0640";
        description = ''
          Octal file mode string (such as `"0640"`). Targets containing a
          private key must not grant other access or execute permissions.
        '';
      };

      before = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Hook command run before replacing changed files. Requires `after`.";
      };

      after = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Hook command run after replacing changed files (or on rollback recovery).";
      };
    };
  };

  tlsaTypeSubmodule = types.submodule {
    options = {
      usage = mkOption {
        type = types.enum [ 3 ];
        default = 3;
        description = "TLSA certificate usage (`3` = DANE-EE).";
      };

      selector = mkOption {
        type = types.enum [ 1 ];
        default = 1;
        description = "TLSA selector (`1` = SPKI).";
      };

      matchingType = mkOption {
        type = types.enum [
          1
          2
        ];
        default = 1;
        description = "TLSA matching type (`1` = SHA-256, `2` = SHA-512).";
      };
    };
  };

  tlsaSubmodule = types.submodule {
    options = {
      providers = mkOption {
        type = providerRoutesType;
        default = null;
        description = "DNS provider(s) for publishing and rotating TLSA records.";
      };

      ports = mkOption {
        type = types.listOf (types.coercedTo types.port toString types.str);
        default = [ ];
        example = [
          443
          "853/tcp"
        ];
        description = "Ports (with optional `/tcp`, `/udp`, `/sctp` protocol) for TLSA records.";
      };

      names = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Explicit base (sub)domains for TLSA owners, overriding certificate DNS names.";
      };

      ttl = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        example = 3600;
        description = "TLSA record TTL in seconds (must be less than the renewal window).";
      };

      type = mkOption {
        type = types.nullOr tlsaTypeSubmodule;
        default = null;
        description = "TLSA usage, selector, and matching type (defaults to `3 1 1`).";
      };
    };
  };

  failoverEntrySubmodule = types.submodule {
    options = {
      account = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Explicit ACME account name to try as a failover issuer.";
      };

      ca = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "ACME CA profile name (implicit `ca:<name>` account) to try as a failover issuer.";
      };
    };
  };

  caSubmodule = types.submodule {
    options = {
      type = mkOption {
        type = types.nullOr (
          types.enum [
            "acme"
            "local"
          ]
        );
        default = null;
        description = "CA type (`acme` or `local`). Defaults to `acme`.";
      };

      directory = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "ACME directory URL. Required for custom ACME CAs.";
      };

      proxy = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "socks5h://127.0.0.1:9050";
        description = "Optional proxy URL (`http`, `https`, `socks5`, `socks5h`) for ACME requests.";
      };

      persistIdentifier = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "CA identifier embedded in `dns-persist-01` standing records.";
      };

      profile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Default ACME certificate profile requested from this CA.";
      };

      commonName = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Subject common name for a `local` CA certificate.";
      };

      validFor = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "3650d";
        description = "Validity duration for a `local` CA certificate (default 10 years).";
      };

      key = mkOption {
        type = types.nullOr (mkKeySubmodule {
          allowReuse = false;
        });
        default = null;
        description = "Key generation parameters for a `local` CA.";
      };
    };
  };

  eabSubmodule = types.submodule {
    options = {
      kid = mkOption {
        type = types.str;
        description = "External Account Binding key identifier.";
      };

      hmacKey = mkOption {
        type = secretSourceSubmodule;
        description = "Secret source for the External Account Binding HMAC key.";
      };
    };
  };

  accountSubmodule = types.submodule {
    options = {
      ca = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "ACME CA profile name. Defaults to the account name when omitted.";
      };

      email = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional ACME account contact email.";
      };

      proxy = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional proxy URL overriding the CA's proxy for this account.";
      };

      eab = mkOption {
        type = types.nullOr eabSubmodule;
        default = null;
        description = "Optional External Account Binding credentials for account registration.";
      };
    };
  };

  providerSettingValueType = types.coercedTo (types.oneOf [
    types.str
    types.int
  ]) (x: [ (toString x) ]) (types.listOf (types.coercedTo types.int toString types.str));

  providerSubmodule = types.submodule {
    options = {
      type = mkOption {
        type = types.enum [ "dns" ];
        default = "dns";
        description = "Provider type (currently `dns`).";
      };

      driver = mkOption {
        type = types.enum [
          "exec"
          "manual"
          "nsupdate"
          "rfc2136"
          "pdns"
          "powerdns"
        ];
        description = "DNS provider driver.";
      };

      propagation = mkOption {
        type = types.nullOr (
          types.enum [
            "provider"
            "tool"
          ]
        );
        default = null;
        description = "Whether the provider (`provider`) or gibcert (`tool`) handles DNS propagation checks.";
      };

      command = mkOption {
        type = types.nullOr (types.coercedTo types.str (x: [ x ]) (types.listOf types.str));
        default = null;
        example = [ "/run/current-system/sw/libexec/gibdns/gibdns-cloudflare" ];
        description = ''
          Executable (and optional arguments) for `exec` (gibdns) or
          `rfc2136`/`nsupdate` drivers. Accepts a single string or an argv list.
        '';
      };

      zone = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Explicit DNS zone name for `exec` or `rfc2136`/`nsupdate` providers.";
      };

      server = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Nameserver address for `rfc2136`/`nsupdate` providers.";
      };

      apiUrl = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Base API URL (for example PowerDNS `api-url` or custom `exec` providers).";
      };

      serverId = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "PowerDNS server ID (`server-id`, default `localhost`).";
      };

      ttl = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        description = "Record TTL in seconds (for example PowerDNS `ttl`).";
      };

      settings = mkOption {
        type = types.attrsOf providerSettingValueType;
        default = { };
        description = ''
          Arbitrary additional driver-specific configuration fields emitted
          verbatim into the provider block (forwarded as `provider.config` to
          `exec`/gibdns providers).
        '';
      };

      secrets = mkOption {
        type = types.attrsOf secretSourceSubmodule;
        default = { };
        description = "Named secrets passed to the DNS driver.";
      };
    };
  };

  reloadServicesOption = lib.optionalAttrs enableReloadServices {
    reloadServices = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "nginx.service" ];
      description = ''
        NixOS convenience option: systemd unit names to reload (via coalesced
        `systemctl try-reload-or-restart <unit>`) whenever deployed material
        changes.
      '';
    };
  };

  groupSubmodule = types.submodule {
    options = {
      account = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Inherited ACME account name.";
      };

      ca = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Inherited CA profile name (ACME implicit account or local CA).";
      };

      profile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Inherited ACME certificate profile.";
      };

      preferredChain = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Inherited preferred ACME certificate chain name.";
      };

      validFor = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Inherited validity duration for local CA certificates.";
      };

      key = mkOption {
        type = types.nullOr (mkKeySubmodule {
          allowReuse = true;
        });
        default = null;
        description = "Inherited certificate key settings.";
      };

      challenge = mkOption {
        type = types.nullOr challengeSubmodule;
        default = null;
        description = "Inherited ACME challenge configuration.";
      };

      onion = mkOption {
        type = types.nullOr onionSubmodule;
        default = null;
        description = "Inherited Tor `.onion` key and in-band CAA configuration.";
      };

      renew = mkOption {
        type = types.nullOr renewSubmodule;
        default = null;
        description = "Inherited renewal window configuration.";
      };

      deploys = mkOption {
        type = types.attrsOf certDeploySubmodule;
        default = { };
        description = "Inherited deployment targets merged by target name.";
      };

      reloads = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Inherited coalesced local reload commands.";
      };
    }
    // reloadServicesOption;
  };

  hostSubmodule = types.submodule {
    options = {
      address = mkOption {
        type = types.str;
        example = "web1.example.net";
        description = "Hostname or IP address passed to `ssh`.";
      };

      user = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "gibdeploy";
        description = "SSH login user on the remote host.";
      };

      port = mkOption {
        type = types.nullOr types.port;
        default = null;
        description = "SSH port on the remote host.";
      };

      identityFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/run/secrets/gibcert-deploy-ed25519";
        description = "Absolute runtime path to the SSH private key (string path, never a Nix path literal).";
      };

      knownHosts = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/etc/gibcert/known_hosts";
        description = "Absolute path to a `known_hosts` file used for strict host key verification.";
      };

      timeout = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "30s";
        description = "SSH connect timeout duration (default `30s`).";
      };

      remoteCommand = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/run/current-system/sw/bin/gibcert-receive";
        description = "Command executed on the remote host to start `gibcert-receive`.";
      };
    };
  };

  certificateSubmodule = types.submodule {
    options = {
      account = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Explicit ACME account name. Mutually exclusive with `ca`.";
      };

      ca = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "CA profile name (ACME implicit account or local CA). Mutually exclusive with `account`.";
      };

      groups = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Names of `groups` blocks to inherit settings from.";
      };

      requires = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Certificates that must succeed before this certificate is processed.";
      };

      wants = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Certificates that should be processed before this certificate (advisory ordering).";
      };

      names = mkOption {
        type = types.listOf types.str;
        example = [
          "example.com"
          "www.example.com"
        ];
        description = "Subject names (DNS names, IP addresses per RFC 8738, or Tor v3 `.onion` names per RFC 9799).";
      };

      validFor = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Validity duration for local CA certificates (default `90d`).";
      };

      preferredChain = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Preferred ACME certificate chain name.";
      };

      profile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "ACME certificate profile overriding the CA default.";
      };

      key = mkOption {
        type = types.nullOr (mkKeySubmodule {
          allowReuse = true;
        });
        default = null;
        description = "Certificate key settings.";
      };

      challenge = mkOption {
        type = types.nullOr challengeSubmodule;
        default = null;
        description = "ACME challenge settings (optional when inherited from a group or `globalChallenge`).";
      };

      onion = mkOption {
        type = types.nullOr onionSubmodule;
        default = null;
        description = "Tor hidden service identity keys and optional in-band CAA records (RFC 9799).";
      };

      renew = mkOption {
        type = types.nullOr renewSubmodule;
        default = null;
        description = "Certificate renewal window settings.";
      };

      deploys = mkOption {
        type = types.attrsOf certDeploySubmodule;
        default = { };
        description = "Named deployment targets for this certificate.";
      };

      reloads = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Coalesced local reload commands run when any deploy on this certificate changes.";
      };

      tlsa = mkOption {
        type = types.nullOr tlsaSubmodule;
        default = null;
        description = "DANE TLSA record management settings.";
      };

      failover = mkOption {
        type = types.listOf failoverEntrySubmodule;
        default = [ ];
        description = "Ordered alternate ACME issuers tried when the primary issuer fails.";
      };
    }
    // reloadServicesOption;
  };

  echCipherSuiteSubmodule = types.submodule {
    options = {
      kdf = mkOption {
        type = types.enum [
          "hkdf-sha256"
          "hkdf-sha384"
          "hkdf-sha512"
        ];
        description = "HPKE key derivation function.";
      };

      aead = mkOption {
        type = types.enum [
          "aes-128-gcm"
          "aes-256-gcm"
          "chacha20-poly1305"
        ];
        description = "HPKE AEAD cipher.";
      };
    };
  };

  echKeySubmodule = types.submodule {
    options = {
      kem = mkOption {
        type = types.nullOr (
          types.enum [
            "x25519"
            "p256"
            "p384"
            "mlkem768-x25519"
            "mlkem768-p256"
            "mlkem1024-p384"
            "mlkem768"
            "mlkem1024"
          ]
        );
        default = null;
        description = "HPKE KEM algorithm (default `x25519`).";
      };

      cipherSuites = mkOption {
        type = types.listOf echCipherSuiteSubmodule;
        default = [ ];
        description = "HPKE cipher suites advertised in the `ECHConfig`.";
      };
    };
  };

  echRotateSubmodule = types.submodule {
    options = {
      every = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "24h";
        description = "ECH key rotation interval (default `24h`, minimum `1m`).";
      };

      gracePeriod = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "2h";
        description = "Duration a retired ECH key stays deployed for decryption after DNS flips.";
      };
    };
  };

  echDnsSubmodule = types.submodule {
    options = {
      provider = mkOption {
        type = types.str;
        description = "DNS provider name for publishing `HTTPS` or `SVCB` records.";
      };

      mode = mkOption {
        type = types.nullOr (
          types.enum [
            "replace"
            "patch"
          ]
        );
        default = null;
        description = "DNS ownership mode (`replace` or `patch`, default `replace`).";
      };

      type = mkOption {
        type = types.nullOr (
          types.enum [
            "https"
            "svcb"
          ]
        );
        default = null;
        description = "DNS record type (`https` or `svcb`, default `https`).";
      };

      scheme = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "dns";
        description = "Service scheme required when `type = \"svcb\"`.";
      };

      port = mkOption {
        type = types.nullOr types.port;
        default = null;
        description = "Service port (`1..65535`). Optional for `https` (default 443), required for `svcb`.";
      };

      ttl = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        description = "Record TTL in seconds (must be less than `rotate.gracePeriod`).";
      };

      priority = mkOption {
        type = types.nullOr (types.ints.between 1 65535);
        default = null;
        description = "ServiceMode priority (`replace` mode only, default `1`).";
      };

      target = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "SvcTargetName (`replace` mode only, default `.`).";
      };

      alpn = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [
          "h3"
          "h2"
        ];
        description = "ALPN protocol IDs (`replace` mode only).";
      };

      noDefaultAlpn = mkOption {
        type = types.bool;
        default = false;
        description = "Set the `no-default-alpn` SvcParam (`replace` mode only).";
      };

      ipv4Hints = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "IPv4 hint addresses (`replace` mode only).";
      };

      ipv6Hints = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "IPv6 hint addresses (`replace` mode only).";
      };

      names = mkOption {
        type = types.listOf types.str;
        description = "DNS owner names where `HTTPS`/`SVCB` records are published.";
      };
    };
  };

  echDeploySubmodule = types.submodule {
    options = {
      hosts = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Remote host block names to deploy to over SSH. Empty installs locally.";
      };

      current = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Private RFC 9934 `.ech` PEM path for the active or staged key.";
      };

      previous = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Private RFC 9934 `.ech` PEM path for the retiring (or unpublished standby) key.";
      };

      config = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Public raw binary `ECHConfigList` path.";
      };

      configPem = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Public `ECHCONFIG` PEM file path.";
      };

      configB64 = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Public base64-encoded `ECHConfigList` file path.";
      };

      json = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Private structured JSON key list path.";
      };

      owner = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "File owner name applied to deployed ECH files.";
      };

      group = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "File group name applied to deployed ECH files.";
      };

      mode = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "0640";
        description = "Octal file mode string for deployed ECH files.";
      };

      before = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Hook command run before replacing changed ECH files. Requires `after`.";
      };

      after = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Hook command run after replacing changed ECH files (or on rollback recovery).";
      };
    };
  };

  echSubmodule = types.submodule {
    options = {
      publicName = mkOption {
        type = types.str;
        example = "public.example.com";
        description = "Outer SNI hostname encoded in the `ECHConfig`.";
      };

      maxNameLength = mkOption {
        type = types.nullOr (types.ints.between 1 255);
        default = null;
        description = "Maximum inner SNI padding length (`1..255`, default `64`).";
      };

      key = mkOption {
        type = types.nullOr echKeySubmodule;
        default = null;
        description = "HPKE key parameters.";
      };

      rotate = mkOption {
        type = types.nullOr echRotateSubmodule;
        default = null;
        description = "ECH key rotation schedule and grace period.";
      };

      dns = mkOption {
        type = types.attrsOf echDnsSubmodule;
        default = { };
        description = "Named DNS `HTTPS`/`SVCB` publication targets.";
      };

      deploys = mkOption {
        type = types.attrsOf echDeploySubmodule;
        default = { };
        description = "Named local or remote ECH deployment targets.";
      };

      reloads = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Coalesced local reload commands run after ECH deployment and before DNS publication.";
      };
    }
    // reloadServicesOption;
  };

  globalChallengeSubmodule = types.submodule {
    options = {
      type = mkOption {
        type = types.enum [ "http-01" ];
        default = "http-01";
        description = "Global challenge type (only `http-01` is supported at top level).";
      };

      webroot = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/www/acme-challenge";
        description = "Default webroot directory for HTTP-01 challenges.";
      };

      listen = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = ":80";
        description = "Default standalone HTTP-01 listen address.";
      };
    };
  };
in
{
  includes = mkOption {
    type = types.listOf types.str;
    default = [ ];
    description = ''
      Top-level `include` file paths, globs, or directories. Build-time
      validation cannot see files that only exist on the target machine: a
      literal path to one fails the build, while a glob (such as
      `/etc/gibcert/conf.d/*.scfg`) matches nothing and passes.
    '';
  };

  globalChallenge = mkOption {
    type = types.nullOr globalChallengeSubmodule;
    default = null;
    description = "Optional global `challenge http-01` default.";
  };

  cas = mkOption {
    type = types.attrsOf caSubmodule;
    default = { };
    description = "Custom ACME or local CA profiles (override built-ins by name).";
  };

  accounts = mkOption {
    type = types.attrsOf accountSubmodule;
    default = { };
    description = "ACME account declarations.";
  };

  providers = mkOption {
    type = types.attrsOf providerSubmodule;
    default = { };
    description = "DNS provider declarations (for DNS-01, dns-persist-01, TLSA, and ECH).";
  };

  groups = mkOption {
    type = types.attrsOf groupSubmodule;
    default = { };
    description = "Named reusable certificate setting bundles.";
  };

  hosts = mkOption {
    type = types.attrsOf hostSubmodule;
    default = { };
    description = "Remote SSH deployment hosts running `gibcert-receive`.";
  };

  certificates = mkOption {
    type = types.attrsOf certificateSubmodule;
    default = { };
    description = "Managed TLS certificates.";
  };

  ech = mkOption {
    type = types.attrsOf echSubmodule;
    default = { };
    description = "Managed TLS Encrypted Client Hello (ECH, RFC 9849) key sets.";
  };

  extraConfig = mkOption {
    type = types.lines;
    default = "";
    description = "Additional raw `gibcert.scfg` text appended at the end of the generated configuration.";
  };
}
