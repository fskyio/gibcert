# Nix Integration

gibcert ships a Nix flake providing:

- **Packages:** `packages.<system>.gibcert` (full CLI + receiver) and `packages.<system>.gibcert-receive` (standalone zero-dependency SSH receiver for target hosts)
- **Overlay:** `overlays.default` (adds `pkgs.gibcert` and `pkgs.gibcert-receive`)
- **Pure config library:** `lib` (`toSCFG`, `evalConfig`, `renderConfig`, `mkConfigFile`, `resolvePaths`)
- **NixOS modules:** `nixosModules.default`, `nixosModules.gibcert` (controller), and `nixosModules.gibcert-receive` (SSH receiver)
- **Home Manager module:** `homeManagerModules.default` (Linux XDG + systemd user timer, macOS launchd agent)
- **nix-darwin module:** `darwinModules.default` (macOS system launchd daemon)

Every generated `gibcert.scfg` derivation is validated at build time with `gibcert check --no-preflight` so configuration errors fail `nixos-rebuild build` / `darwin-rebuild build` / `home-manager build` before activation.

## Flake Input

Add gibcert to your `flake.nix`:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    gibcert = {
      url = "git+https://gitfield.org/fsky/gibcert";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };
}
```

## NixOS Controller (`services.gibcert`)

Import `gibcert.nixosModules.gibcert` (or `gibcert.nixosModules.default` for both controller and receiver). Setting `services.gibcert.enable = true` writes the validated config to `/etc/gibcert/gibcert.scfg`, installs `gibcert`, configures the hardened systemd service, and enables `gibcert.timer` by default (disable with `timer.enable = false` if you only want manual runs).

```nix
{ config, pkgs, ... }:
{
  services.gibcert = {
    enable = true;

    # Optional: split issuance (unprivileged user + DNS/EAB credentials)
    # from deployment (read-only canonical state + zero issuer credentials).
    privilegeSeparation.enable = true;

    accounts.letsencrypt = {
      ca = "letsencrypt";
      email = "admin@example.com";
    };
    accounts.zerossl = {
      ca = "zerossl";
      eab = {
        kid = "external-account-id";
        hmacKey.credentialFile = config.sops.secrets.zerossl-hmac.path;
      };
    };

    providers.cloudflare = {
      driver = "exec";
      command = [ "/usr/libexec/gibdns/gibdns-cloudflare" ];
      zone = "example.com.";
      # Wires LoadCredential= onto the issuer unit only and emits
      # `systemd-credential <name>` in gibcert.scfg so secrets never enter /nix/store.
      secrets.api-token.credentialFile = config.sops.secrets.cloudflare-token.path;
    };

    groups.web = {
      account = "letsencrypt";
      key = {
        type = "ecdsa";
        curve = "p384";
        reuse = true;
      };
      challenge = {
        type = "dns-01";
        # Accepts a single provider string ("cloudflare") or domain routing:
        providers = {
          cloudflare = [ ];
          # desec = [ "example.net" "example.org" ];
        };
      };
      deploys.nginx = {
        fullchain = "/var/lib/nginx/tls/{cert}/fullchain.pem";
        key = "/var/lib/nginx/tls/{cert}/privkey.pem";
        owner = "root";
        group = "nginx";
        mode = "0640";
      };
      # Emits coalesced `reload "<systemd>/bin/systemctl try-reload-or-restart nginx.service"`.
      reloadServices = [ "nginx.service" ];
    };

    certificates."example.com" = {
      groups = [ "web" ];
      names = [
        "example.com"
        "*.example.com"
      ];
      tlsa = {
        providers = "cloudflare";
        ports = [
          443
          "853/tcp"
        ];
        ttl = 3600;
      };
      failover = [ { account = "zerossl"; } ];
    };

    ech.edge = {
      publicName = "example.com";
      rotate = {
        every = "6h";
        gracePeriod = "2h";
      };
      dns.alias = {
        provider = "cloudflare";
        mode = "replace";
        alpn = [
          "h3"
          "h2"
        ];
        names = [ "ech.example.com" ];
      };
      deploys.nginx = {
        current = "/var/lib/nginx/ech/current.ech";
        previous = "/var/lib/nginx/ech/previous.ech";
        owner = "root";
        group = "nginx";
        mode = "0640";
      };
      reloadServices = [ "nginx.service" ];
    };
  };

  # Reference resolved deploy paths (with group inheritance and {cert}/{name}
  # expansion applied) from other NixOS service modules:
  services.nginx.virtualHosts."example.com" = {
    sslCertificate =
      config.services.gibcert.resolved.certificates."example.com".deploys.nginx.fullchain;
    sslCertificateKey =
      config.services.gibcert.resolved.certificates."example.com".deploys.nginx.key;
  };
}
```

### First Issuance

`nixos-rebuild switch` enables the timer but does not issue anything, and the first timer run can be up to a day away. Until then the deployed files do not exist, so a service that needs them (such as nginx in the example above) fails to start. After the first switch, issue the certificates and start the service:

```sh
sudo systemctl start gibcert.service
sudo systemctl reset-failed nginx.service
sudo systemctl restart nginx.service
```

`reloadServices` only reloads services that are already running, so it does not start nginx for you. Later renewals need no manual steps.

### Runtime Includes

Build-time validation runs in a sandbox that cannot see files on the target machine. A literal path in `includes` that only exists there fails the build; use a glob such as `/etc/gibcert/conf.d/*.scfg`, which matches nothing in the sandbox, or set `validateConfig = false`. Included files are not validated at build time.

### Secrets Hygiene

Rendered `gibcert.scfg` files are stored in the world-readable `/nix/store`. Never put real API tokens, EAB HMAC keys, or Tor hidden service keys in `value`, and always pass secret file paths as **strings** (such as `"/run/secrets/cloudflare-token"` or `config.sops.secrets.<name>.path`), never Nix path literals (`./token`), which would copy the file into `/nix/store`.

On NixOS, prefer `credentialFile`: it automatically adds `LoadCredential=` to the issuer service (never the deployer in two-phase mode) and writes `systemd-credential <name>` into `gibcert.scfg`, allowing an unprivileged issuer unit to read root-owned secret files managed by `sops-nix` or `agenix`. All native `gibcert` secret sources (`file`, `systemdCredential`, `env`, `command`, and `value` for non-sensitive identifiers) are also supported.

### Privilege-Separated Two-Phase Mode

When `services.gibcert.privilegeSeparation.enable = true`:

- `gibcert-issue.service` runs as the dedicated unprivileged `gibcert` user (`ProtectSystem=strict`, `ProtectHome=yes`), holds all `LoadCredential=` entries, and executes `gibcert renew --no-deploy`. When any standalone `http-01` or `tls-alpn-01` listener binds a privileged port (`< 1024`), `CAP_NET_BIND_SERVICE` is granted automatically.
- `gibcert-deploy.service` runs with `ReadOnlyPaths=/var/lib/gibcert`, zero issuer credentials, and `StateDirectory=gibcert-deploy`, executing `gibcert deploy --all`.
- When ECH blocks define both `deploy` and `dns` targets, `gibcert-ech-publish.service` runs after `gibcert-deploy.service` to publish newly staged keys in DNS and promote them.
- `gibcert.service` coordinates the phases in order (`gibcert-issue` -> `gibcert-deploy` -> optional `gibcert-ech-publish`), while each phase can still be invoked independently. A failed phase does not stop the later ones, but `gibcert.service` then fails too, so monitoring that unit is enough.
- `/var/lib/gibcert` is handed over to the `gibcert` user on activation, so the mode can be enabled on an existing single-service installation.
- The system `gibcert` binary is wrapped with default `GIBCERT_DEPLOY_STATE_DIR` (and `GIBCERT_STATE_DIR` if customized) so interactive `sudo gibcert list` / `plan` / `show` commands read the same state without extra flags.

### Timers and ECH Cadence

- `timer.enable` defaults to `true` (`*-*-* 03:17:00` with `RandomizedDelaySec=6h`).
- `echTimer.enable` automatically defaults to `true` (`hourly`) when any `ech` block configures `rotate.every` or `rotate.gracePeriod` shorter than 24 hours (see [Systemd Setup](systemd.md#timer-behavior)).
- `prune.enable` defaults to `false` and can enable an opt-in weekly `gibcert prune --yes` timer (local state only; `--deactivate` is intentionally not exposed for unattended timers).

### Runtime Tools

The base `gibcert` package stays minimal and does not wrap heavy tools. The NixOS module automatically adds `openssh` to unit `PATH` when `hosts` is non-empty and `bind.dnsutils` when an `rfc2136`/`nsupdate` provider omits `command`. Use `extraPackages` for additional hook or secret-command dependencies.

## NixOS Remote Receiver (`services.gibcert-receive`)

On target hosts that only receive certificates and ECH material over SSH (see [Remote Deploy](remote-deploy.md)), import `gibcert.nixosModules.gibcert-receive`. It installs only the standalone zero-dependency `gibcert-receive` package, creates the dedicated deploy user, sets up setgid destination directories with POSIX ACLs via `systemd-tmpfiles`, and generates `restrict,command="gibcert-receive ..."` forced commands in `authorized_keys`. Every policy must set `allowDirs` and either `allowHooks` or `noHooks = true`:

```nix
{ ... }:
{
  services.gibcert-receive = {
    enable = true;
    user = "gibdeploy";

    directories."/var/lib/nginx/tls" = {
      group = "nginx";
      mode = "2750";
    };

    policies.nginx = {
      authorizedKeys = [ "ssh-ed25519 AAAA... gibcert-controller" ];
      allowDirs = [ "/var/lib/nginx/tls" ];
      allowHooks = [ "sudo -n /run/current-system/sw/bin/systemctl reload nginx" ];
      # Or reject all hooks:
      # noHooks = true;
    };
  };

  # Keep privilege escalation narrow and explicit when a hook reloads a service:
  security.sudo.extraRules = [
    {
      users = [ "gibdeploy" ];
      commands = [
        {
          command = "/run/current-system/sw/bin/systemctl reload nginx";
          options = [ "NOPASSWD" ];
        }
      ];
    }
  ];
}
```

## Home Manager (`homeManagerModules.default`)

Import `gibcert.homeManagerModules.default` for per-user certificate management on Linux (writes `$XDG_CONFIG_HOME/gibcert/gibcert.scfg` and configures `systemd.user` service/timer units) or macOS (writes `~/Library/Application Support/gibcert/gibcert.scfg` and configures `launchd.agents`):

```nix
{ ... }:
{
  services.gibcert = {
    enable = true;

    cas.dev.type = "local";

    certificates."dev.local" = {
      ca = "dev";
      names = [ "dev.local" ];
      deploys.local = {
        fullchain = "/home/alice/.local/share/dev-tls/fullchain.pem";
        key = "/home/alice/.local/share/dev-tls/privkey.pem";
        mode = "0600";
      };
    };
  };
}
```

## nix-darwin (`darwinModules.default`)

Import `gibcert.darwinModules.default` on macOS for system-level `launchd.daemons.gibcert` (and optional `launchd.daemons.gibcert-ech`) management and an activation symlink at `/Library/Application Support/gibcert/gibcert.scfg`:

```nix
{ ... }:
{
  services.gibcert = {
    enable = true;

    accounts.letsencrypt = {
      ca = "letsencrypt";
      email = "admin@example.com";
    };

    certificates."mac.example.com" = {
      account = "letsencrypt";
      names = [ "mac.example.com" ];
      challenge = {
        type = "http-01";
        webroot = "/var/www/acme-challenge";
      };
    };
  };
}
```

## Standalone Config Library (`gibcert.lib`)

The pure SCFG renderer and config builder live under `nix/lib/` with no NixOS or systemd dependencies, so you can generate validated `gibcert.scfg` files for containers, non-Nix hosts, or custom derivations:

```nix
let
  configFile = gibcert.lib.mkConfigFile {
    inherit pkgs;
    gibcert = gibcert.packages.${pkgs.stdenv.hostPlatform.system}.gibcert;
    config = {
      cas.internal.type = "local";
      certificates."app.internal" = {
        ca = "internal";
        names = [ "app.internal" ];
      };
    };
  };
in
configFile
```

The Nix implementation is split into three layers so other declarative systems (such as GNU Guix) can mirror it directly:

1. `nix/lib/scfg.nix`: pure SCFG AST and quoting/serialization matching `go-scfg`.
2. `nix/lib/options.nix` + `nix/lib/config.nix`: OS-independent typed `gibcert.scfg` schema, path template resolver, and build-time `gibcert check --no-preflight` verification.
3. `nix/modules/{nixos,home-manager,darwin}/`: OS service, timer/launchd, and SSH receiver wiring.
