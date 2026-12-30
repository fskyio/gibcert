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

# Pure evaluation and build-time `gibcert check --no-preflight` verification
# covering the SCFG renderer, standalone lib.mkConfigFile, NixOS controller
# and receiver modules, Home Manager module, and nix-darwin module.
{
  self,
  pkgs,
  nixpkgs,
}:

let
  inherit (pkgs) lib;
  gibcertLib = import ../lib { inherit lib; };
  gibcertPkg = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert;
  receivePkg = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert-receive;

  assertEq =
    name: got: want:
    if got == want then
      true
    else
      throw "gibcert nix check ${name} failed:\n  got:  ${builtins.toJSON got}\n  want: ${builtins.toJSON want}";

  # 1. Pure SCFG serializer checks.
  scfgChecks = [
    (assertEq "quote-simple" (gibcertLib.quoteAtom "example.com") "example.com")
    (assertEq "quote-wildcard" (gibcertLib.quoteAtom "*.example.com") "*.example.com")
    (assertEq "quote-url" (gibcertLib.quoteAtom "https://acme-v02.api.letsencrypt.org/directory")
      "https://acme-v02.api.letsencrypt.org/directory"
    )
    (assertEq "quote-empty" (gibcertLib.quoteAtom "") ''""'')
    (assertEq "quote-spaces" (gibcertLib.quoteAtom "systemctl reload nginx")
      ''"systemctl reload nginx"''
    )
    (assertEq "quote-braces" (gibcertLib.quoteAtom "/etc/nginx/tls/{cert}/fullchain.pem")
      ''"/etc/nginx/tls/{cert}/fullchain.pem"''
    )
    (assertEq "quote-ipv6" (gibcertLib.quoteAtom "[::1]:80") ''"[::1]:80"'')
    (assertEq "quote-escapes" (gibcertLib.quoteAtom ''say "hi" \o/'') ''"say \"hi\" \\o/"'')
    (assertEq "reject-newline" (builtins.tryEval (gibcertLib.quoteAtom "bad\nline")).success false)
  ];

  # 2. Comprehensive standalone config covering every gibcert.scfg block type,
  #    validated by running `gibcert check --no-preflight` inside the derivation.
  comprehensiveConfigFile = gibcertLib.mkConfigFile {
    inherit pkgs;
    gibcert = gibcertPkg;
    name = "comprehensive-gibcert.scfg";
    config = {
      globalChallenge = {
        type = "http-01";
        webroot = "/var/www/acme-challenge";
      };

      cas = {
        internal = {
          type = "local";
          commonName = "Example Internal CA";
          validFor = "3650d";
          key = {
            type = "ecdsa";
            curve = "p384";
          };
        };
        onion-ca = {
          type = "acme";
          directory = "http://acme.api.35ukth27shac6ef2n3brtcjoft3yg64qxjkadvkx7ueytjolzvbyvnqd.onion/directory";
          proxy = "socks5h://127.0.0.1:9050";
          profile = "shortlived";
        };
      };

      accounts = {
        le = {
          ca = "letsencrypt";
          email = "admin@example.com";
        };
        zerossl = {
          ca = "zerossl";
          email = "admin@example.com";
          eab = {
            kid = "external-kid";
            hmacKey.systemdCredential = "zerossl-hmac";
          };
        };
        onion-acct = {
          ca = "onion-ca";
        };
      };

      providers = {
        cloudflare = {
          driver = "exec";
          command = [
            "/usr/libexec/gibdns/gibdns-cloudflare"
            "--profile"
            "prod"
          ];
          zone = "example.com.";
          settings = {
            api-endpoint = "https://api.cloudflare.com/client/v4";
            tags = [
              "prod"
              "tls"
            ];
          };
          secrets.api-token.file = "/run/secrets/cf-token";
        };
        desec = {
          driver = "exec";
          command = "/usr/libexec/gibdns/gibdns-desec";
          secrets.token.env = "DESEC_TOKEN";
        };
        pdns = {
          driver = "powerdns";
          apiUrl = "https://ns.example.net";
          serverId = "localhost";
          ttl = 60;
          propagation = "provider";
          secrets.api-key.command = [
            "cat"
            "/run/secrets/pdns-key"
          ];
        };
        rfc = {
          driver = "rfc2136";
          server = "192.0.2.53";
          zone = "lab.example.com";
          secrets.tsig-key.systemdCredential = "rfc-tsig";
        };
      };

      groups.web = {
        account = "le";
        key = {
          type = "ecdsa";
          curve = "p384";
          reuse = true;
        };
        challenge = {
          type = "dns-01";
          providers = {
            cloudflare = [ ];
            desec = [ "example.net" ];
            rfc = [ "lab.example.com" ];
          };
          propagationTimeout = "120s";
        };
        renew.beforeExpiry = "30d";
        deploys.nginx = {
          fullchain = "/etc/nginx/tls/{cert}/fullchain.pem";
          key = "/etc/nginx/tls/{cert}/privkey.pem";
          owner = "root";
          group = "nginx";
          mode = "0640";
        };
        reloads = [ "systemctl reload nginx" ];
      };

      hosts.edge1 = {
        address = "edge1.example.net";
        user = "gibdeploy";
        port = 2222;
        identityFile = "/run/secrets/deploy_ed25519";
        knownHosts = "/etc/gibcert/known_hosts";
        timeout = "30s";
        remoteCommand = "/run/current-system/sw/bin/gibcert-receive";
      };

      certificates = {
        "public.example.com" = {
          groups = [ "web" ];
          names = [
            "public.example.com"
            "*.public.example.com"
            "www.example.net"
            "svc.lab.example.com"
          ];
          preferredChain = "ISRG Root X1";
          failover = [
            { account = "zerossl"; }
            { ca = "buypass"; }
          ];
          tlsa = {
            providers = {
              cloudflare = [ ];
              desec = [ "example.net" ];
            };
            ports = [
              443
              "853/tcp"
            ];
            names = [
              "public.example.com"
              "www.example.net"
            ];
            ttl = 3600;
            type = {
              usage = 3;
              selector = 1;
              matchingType = 1;
            };
          };
          deploys.remote-edge = {
            hosts = [ "edge1" ];
            fullchain = "/var/lib/nginx/tls/{name}/fullchain.pem";
            credentialList = "/var/lib/nginx/tls/{name}/credential-list.pem";
            key = "/var/lib/nginx/tls/{name}/privkey.pem";
            group = "nginx";
            mode = "0640";
            before = "echo before";
            after = "sudo -n systemctl reload nginx";
          };
        };

        "ip.example" = {
          ca = "letsencrypt-staging";
          names = [ "192.0.2.10" ];
          challenge = {
            type = "tls-alpn-01";
            listen = "[::]:443";
          };
          key = {
            type = "mldsa65";
          };
          deploys.der = {
            certDer = "/etc/tls/ip/cert.der";
            keyDer = "/etc/tls/ip/key.der";
            mode = "0600";
          };
        };

        "local.internal" = {
          ca = "internal";
          names = [ "local.internal" ];
          validFor = "180d";
          wants = [ "public.example.com" ];
          key = {
            type = "rsa";
            bits = 3072;
          };
          deploys.app = {
            cert = "/etc/app/cert.pem";
            chain = "/etc/app/chain.pem";
            key = "/etc/app/key.pem";
          };
        };

        "dependent.internal" = {
          ca = "internal";
          names = [ "dependent.internal" ];
          requires = [ "local.internal" ];
        };

        "my-onion" = {
          account = "onion-acct";
          names = [
            "5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion"
            "*.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion"
          ];
          challenge.type = "onion-csr-01";
          onion = {
            hsDirs = [ "/var/lib/tor/{cert}" ];
            secretKeys = [
              { systemdCredential = "my-onion-hs-key"; }
            ];
            caa = [
              {
                flags = 128;
                tag = "issue";
                value = "test.acmeforonions.org;validationmethods=onion-csr-01";
              }
            ];
          };
        };
      };

      ech.edge = {
        publicName = "public.example.com";
        maxNameLength = 64;
        key = {
          kem = "x25519";
          cipherSuites = [
            {
              kdf = "hkdf-sha256";
              aead = "aes-128-gcm";
            }
            {
              kdf = "hkdf-sha256";
              aead = "chacha20-poly1305";
            }
          ];
        };
        rotate = {
          every = "6h";
          gracePeriod = "2h";
        };
        dns = {
          alias = {
            provider = "cloudflare";
            mode = "replace";
            type = "https";
            ttl = 300;
            priority = 1;
            target = ".";
            alpn = [
              "h3"
              "h2"
            ];
            ipv4Hints = [ "192.0.2.1" ];
            ipv6Hints = [ "2001:db8::1" ];
            names = [ "ech.example.com" ];
          };
          svcb-dns = {
            provider = "pdns";
            mode = "patch";
            type = "svcb";
            scheme = "dns";
            port = 853;
            names = [ "dot.example.com" ];
          };
        };
        deploys.nginx = {
          current = "/etc/nginx/ech/current.ech";
          previous = "/etc/nginx/ech/previous.ech";
          config = "/etc/nginx/ech/config.bin";
          configPem = "/etc/nginx/ech/config.pem";
          configB64 = "/etc/nginx/ech/config.b64";
          json = "/etc/nginx/ech/keys.json";
          owner = "root";
          group = "nginx";
          mode = "0640";
        };
        reloads = [ "systemctl reload nginx" ];
      };
    };
  };

  isLinux = pkgs.stdenv.hostPlatform.isLinux;

  # 3. Evaluate NixOS controller (two-phase + credentials + reloadServices)
  #    and NixOS receiver modules using nixpkgs' nixosSystem (Linux only).
  nixosEval = nixpkgs.lib.nixosSystem {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      # `default` already includes the other two; importing all must work.
      self.nixosModules.default
      self.nixosModules.gibcert
      self.nixosModules.gibcert-receive
      (
        { lib, ... }:
        {
          system.stateVersion = "25.05";
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "nodev";
            fsType = "ext4";
          };

          services.gibcert = {
            enable = true;
            package = gibcertPkg;
            privilegeSeparation.enable = true;

            globalChallenge = {
              type = "http-01";
              listen = ":80";
            };

            accounts.le = {
              ca = "letsencrypt";
              email = "ops@example.com";
            };

            providers.cf = {
              driver = "exec";
              command = "/usr/libexec/gibdns/gibdns-cloudflare";
              secrets.api-token.credentialFile = "/run/secrets/cf-token";
            };

            groups.web = {
              account = "le";
              deploys.nginx = {
                fullchain = "/var/lib/nginx/tls/{cert}/fullchain.pem";
                key = "/var/lib/nginx/tls/{cert}/privkey.pem";
                group = "nginx";
                mode = "0640";
              };
              reloadServices = [ "nginx.service" ];
            };

            certificates."app.example.com" = {
              groups = [ "web" ];
              names = [ "app.example.com" ];
              challenge = {
                type = "dns-01";
                providers = "cf";
              };
            };

            ech.edge = {
              publicName = "app.example.com";
              rotate = {
                every = "6h";
                gracePeriod = "2h";
              };
              dns.https = {
                provider = "cf";
                names = [ "ech.example.com" ];
              };
              deploys.nginx = {
                current = "/var/lib/nginx/ech/current.ech";
                mode = "0640";
              };
              reloadServices = [ "nginx.service" ];
            };
          };

          services.gibcert-receive = {
            enable = true;
            package = receivePkg;
            directories."/var/lib/nginx/tls" = {
              group = "nginx";
              mode = "2750";
            };
            policies = {
              web = {
                authorizedKeys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey controller@example" ];
                allowDirs = [ "/var/lib/nginx/tls" ];
                allowHooks = [ "sudo -n systemctl reload nginx" ];
              };
              readonly-hooks = {
                authorizedKeys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINoHooksKey backup@example" ];
                allowDirs = [ "/var/lib/app/tls" ];
                noHooks = true;
              };
              unrestricted.authorizedKeys = [ ];
            };
          };
        }
      )
    ];
  };

  nixosCfg = nixosEval.config;
  failedPolicyAssertions =
    policy:
    builtins.filter (
      a: !a.assertion && lib.hasPrefix "services.gibcert-receive.policies.${policy}" a.message
    ) nixosCfg.assertions;
  nixosChecks = [
    (assertEq "nixos-timer-enabled" nixosCfg.services.gibcert.timer.enable true)
    (assertEq "nixos-ech-timer-auto" nixosCfg.services.gibcert.echTimer.enable true)
    (assertEq "nixos-resolved-fullchain"
      nixosCfg.services.gibcert.resolved.certificates."app.example.com".deploys.nginx.fullchain
      "/var/lib/nginx/tls/app.example.com/fullchain.pem"
    )
    (assertEq "nixos-priv-bind-cap"
      nixosCfg.systemd.services.gibcert-issue.serviceConfig.AmbientCapabilities
      [ "CAP_NET_BIND_SERVICE" ]
    )
    (assertEq "nixos-deployer-no-creds" (
      nixosCfg.systemd.services.gibcert-deploy.serviceConfig ? LoadCredential
    ) false)
    (assertEq "nixos-issuer-has-creds"
      (builtins.length nixosCfg.systemd.services.gibcert-issue.serviceConfig.LoadCredential)
      1
    )
    (assertEq "nixos-ech-publish-wired"
      (builtins.elem "gibcert-ech-publish.service" nixosCfg.systemd.services.gibcert.wants)
      true
    )
    (assertEq "nixos-receive-key-count"
      (builtins.length nixosCfg.users.users.gibdeploy.openssh.authorizedKeys.keys)
      2
    )
    (assertEq "nixos-receive-restricted-policy" (failedPolicyAssertions "web") [ ])
    # Neither allowDirs nor a hook policy is set.
    (assertEq "nixos-receive-unrestricted-policy" (builtins.length (
      failedPolicyAssertions "unrestricted"
    )) 2)
  ];

  # 4. Evaluate Home Manager module against minimal HM option stubs (Linux + Darwin).
  mkHomeManagerStub =
    { isDarwin }:
    lib.evalModules {
      specialArgs = {
        pkgs = pkgs // {
          stdenv = pkgs.stdenv // {
            hostPlatform = pkgs.stdenv.hostPlatform // {
              isLinux = !isDarwin;
              inherit isDarwin;
            };
          };
        };
      };
      modules = [
        self.homeManagerModules.default
        self.homeManagerModules.gibcert
        (
          { lib, ... }:
          {
            options = {
              home.packages = lib.mkOption {
                type = lib.types.listOf lib.types.package;
                default = [ ];
              };
              home.homeDirectory = lib.mkOption {
                type = lib.types.str;
                default = "/Users/tester";
              };
              home.file = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = { };
              };
              xdg.configFile = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = { };
              };
              systemd.user.services = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = { };
              };
              systemd.user.timers = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = { };
              };
              launchd.agents = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = { };
              };
            };
            config.services.gibcert = {
              enable = true;
              package = gibcertPkg;
              cas.dev = {
                type = "local";
              };
              certificates."dev.local" = {
                ca = "dev";
                names = [ "dev.local" ];
                deploys.local = {
                  fullchain = "/tmp/dev-fullchain.pem";
                  key = "/tmp/dev-key.pem";
                };
              };
            };
          }
        )
      ];
    };

  hmLinux = (mkHomeManagerStub { isDarwin = false; }).config;
  hmDarwin = (mkHomeManagerStub { isDarwin = true; }).config;

  hmChecks = [
    (assertEq "hm-linux-xdg" (hmLinux.xdg.configFile ? "gibcert/gibcert.scfg") true)
    (assertEq "hm-linux-timer" (hmLinux.systemd.user.timers ? gibcert) true)
    (assertEq "hm-darwin-file" (
      hmDarwin.home.file ? "Library/Application Support/gibcert/gibcert.scfg"
    ) true)
    (assertEq "hm-darwin-agent" (hmDarwin.launchd.agents ? gibcert) true)
  ];

  # 5. Evaluate nix-darwin module against minimal nix-darwin option stubs.
  darwinEval = lib.evalModules {
    specialArgs = { inherit pkgs; };
    modules = [
      self.darwinModules.default
      self.darwinModules.gibcert
      (
        { lib, ... }:
        {
          options = {
            environment.systemPackages = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [ ];
            };
            system.activationScripts.postActivation.text = lib.mkOption {
              type = lib.types.lines;
              default = "";
            };
            launchd.daemons = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = { };
            };
          };
          config.services.gibcert = {
            enable = true;
            package = gibcertPkg;
            cas.dev.type = "local";
            certificates."mac.local" = {
              ca = "dev";
              names = [ "mac.local" ];
            };
          };
        }
      )
    ];
  };

  darwinCfg = darwinEval.config;
  darwinChecks = [
    (assertEq "darwin-daemon" (darwinCfg.launchd.daemons ? gibcert) true)
    (assertEq "darwin-config-link"
      (lib.hasInfix "/Library/Application Support/gibcert/gibcert.scfg" darwinCfg.system.activationScripts.postActivation.text)
      true
    )
  ];

  allEvalPassed = lib.all (x: x) (
    scfgChecks ++ lib.optionals isLinux nixosChecks ++ hmChecks ++ darwinChecks
  );
in
assert allEvalPassed;
pkgs.runCommand "gibcert-nix-eval-check" { } ''
  set -euo pipefail
  # Force building and validating every generated config derivation.
  test -f ${comprehensiveConfigFile}
  test -f ${hmLinux.services.gibcert.configFile}
  test -f ${darwinCfg.services.gibcert.configFile}

  mkdir -p "$out"
  cp ${comprehensiveConfigFile} "$out/comprehensive.scfg"
  ${lib.optionalString isLinux ''
    test -f ${nixosCfg.services.gibcert.configFile}

    # Sanity-check generated NixOS config content (credentialFile + reloadServices).
    grep -q 'systemd-credential gibcert-provider-cf-api-token-' ${nixosCfg.services.gibcert.configFile}
    grep -q 'try-reload-or-restart nginx.service' ${nixosCfg.services.gibcert.configFile}

    # Sanity-check generated receiver authorized_keys lines.
    printf '%s\n' ${lib.escapeShellArgs nixosCfg.users.users.gibdeploy.openssh.authorizedKeys.keys} > keys.txt
    grep -q -- '--allow-dir' keys.txt
    grep -q -- '--allow-hook' keys.txt
    grep -q -- '--no-hooks' keys.txt

    cp ${nixosCfg.services.gibcert.configFile} "$out/nixos.scfg"
    cp keys.txt "$out/authorized_keys"
  ''}
''
