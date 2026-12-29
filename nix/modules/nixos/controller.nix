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

{
  self ? null,
}:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  inherit (lib)
    mkEnableOption
    mkOption
    mkIf
    mkDefault
    mkMerge
    types
    ;

  gibcertLib = import ../../lib { inherit lib; };
  cfg = config.services.gibcert;

  defaultPackage =
    if pkgs ? gibcert then
      pkgs.gibcert
    else if self != null then
      self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert
    else
      throw "services.gibcert.package must be set (or apply the gibcert overlay)";

  effectiveDeployStateDir =
    if cfg.deployStateDir != null then
      cfg.deployStateDir
    else if cfg.privilegeSeparation.enable then
      "/var/lib/gibcert-deploy"
    else
      null;

  configFile = gibcertLib.mkValidatedConfigFile {
    inherit pkgs;
    gibcert = cfg.package;
    config = cfg;
    systemctlBin = "${pkgs.systemd}/bin/systemctl";
    validate = cfg.validateConfig;
  };

  autoCreds = gibcertLib.collectCredentials cfg;
  extraCreds = lib.mapAttrsToList (name: path: { inherit name path; }) cfg.extraLoadCredentials;
  allCreds = autoCreds ++ extraCreds;
  loadCredentials = map (c: "${c.name}:${c.path}") allCreds;
  credNames = map (c: c.name) allCreds;

  hasECHDeployAndDNS = gibcertLib.echHasDeployAndDNS cfg;
  needsPrivBind = gibcertLib.needsPrivilegedBind cfg;
  webroots = gibcertLib.collectWebroots cfg;
  needsNsupdate = gibcertLib.needsNsupdate cfg;
  needsSSH = gibcertLib.needsSSH cfg;

  globalFlags = [
    "--config"
    "${configFile}"
    "--state-dir"
    cfg.stateDir
  ]
  ++ lib.optionals (effectiveDeployStateDir != null) [
    "--deploy-state-dir"
    effectiveDeployStateDir
  ]
  ++ [
    "--log-format"
    cfg.logFormat
  ]
  ++ lib.optional cfg.syslog "--syslog";

  renewFlags =
    lib.optionals (cfg.maxJitter != null) [
      "--max-jitter"
      cfg.maxJitter
    ]
    ++ lib.optional cfg.noJitter "--no-jitter"
    ++ lib.optional cfg.verbose "--verbose";

  execCmd = args: lib.escapeShellArgs ([ (lib.getExe cfg.package) ] ++ globalFlags ++ args);

  # Provide a wrapped CLI in systemPackages when non-default state or deploy
  # state paths are configured so interactive `gibcert list/plan/show` matches
  # the systemd units without extra flags (even under sudo).
  cliNeedsWrapper =
    cfg.stateDir != "/var/lib/gibcert" || effectiveDeployStateDir != null || !cfg.manageEtcConfig;

  cliWrapperExtraArgs =
    lib.optionals (!cfg.manageEtcConfig) [
      "--set-default"
      "GIBCERT_CONFIG"
      "${configFile}"
    ]
    ++ lib.optionals (cfg.stateDir != "/var/lib/gibcert") [
      "--set-default"
      "GIBCERT_STATE_DIR"
      cfg.stateDir
    ]
    ++ lib.optionals (effectiveDeployStateDir != null) [
      "--set-default"
      "GIBCERT_DEPLOY_STATE_DIR"
      effectiveDeployStateDir
    ]
    ++ [
      "--argv0"
      "gibcert"
    ];

  cliPackage =
    if !cliNeedsWrapper then
      cfg.package
    else
      pkgs.symlinkJoin {
        name = "gibcert-wrapped-${cfg.package.version or "dev"}";
        paths = [ cfg.package ];
        nativeBuildInputs = [ pkgs.makeWrapper ];
        postBuild = ''
          rm "$out/bin/gibcert"
          makeWrapper ${lib.escapeShellArg (lib.getExe cfg.package)} "$out/bin/gibcert" ${lib.escapeShellArgs cliWrapperExtraArgs}
        '';
      };

  # Base systemd hardening matching contrib/systemd/gibcert.service.
  baseHardening = {
    Nice = 5;
    IOSchedulingClass = "best-effort";
    IOSchedulingPriority = 7;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    NoNewPrivileges = true;
    PrivateDevices = true;
    PrivateTmp = true;
    ProtectClock = true;
    ProtectControlGroups = true;
    ProtectHostname = true;
    ProtectKernelLogs = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    RestrictAddressFamilies = [
      "AF_INET"
      "AF_INET6"
      "AF_UNIX"
    ];
    RestrictNamespaces = true;
    RestrictRealtime = true;
    SystemCallArchitectures = "native";
  };

  issuerPath = lib.optional needsNsupdate pkgs.bind.dnsutils ++ cfg.extraPackages;

  deployerPath = [
    pkgs.bash
    pkgs.coreutils
    pkgs.systemd
  ]
  ++ lib.optional needsSSH pkgs.openssh
  ++ cfg.extraPackages;

  singleServicePath = lib.unique (deployerPath ++ issuerPath);

  issuerServiceBase =
    baseHardening
    // {
      Type = "oneshot";
      User = cfg.privilegeSeparation.user;
      Group = cfg.privilegeSeparation.group;
      CacheDirectory = "gibcert";
      RuntimeDirectory = "gibcert";
      ProtectSystem = "strict";
      ProtectHome = true;
    }
    // lib.optionalAttrs (cfg.stateDir == "/var/lib/gibcert") {
      StateDirectory = "gibcert";
    }
    // lib.optionalAttrs (loadCredentials != [ ]) {
      LoadCredential = loadCredentials;
    }
    // lib.optionalAttrs (webroots != [ ] || cfg.stateDir != "/var/lib/gibcert") {
      ReadWritePaths = webroots ++ lib.optional (cfg.stateDir != "/var/lib/gibcert") cfg.stateDir;
    }
    // lib.optionalAttrs needsPrivBind {
      AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
      CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
    };

  deployerServiceBase =
    baseHardening
    // {
      Type = "oneshot";
      ReadOnlyPaths = [ cfg.stateDir ];
    }
    // lib.optionalAttrs (effectiveDeployStateDir == "/var/lib/gibcert-deploy") {
      StateDirectory = "gibcert-deploy";
      StateDirectoryMode = "0755";
    };

  # `Wants=` does not propagate failures. Later phases should still run after a
  # failed one, but the unit started by the timer must report the failure.
  mkCoordinator = description: phases: {
    inherit description;
    wants = phases;
    after = phases;
    serviceConfig.Type = "oneshot";
    script = ''
      rc=0
      for unit in ${lib.escapeShellArgs phases}; do
        if ${pkgs.systemd}/bin/systemctl is-failed --quiet "$unit"; then
          echo "$unit failed" >&2
          rc=1
        fi
      done
      exit "$rc"
    '';
  };

  pruneFlags =
    lib.optional cfg.prune.certs "--certs"
    ++ lib.optional cfg.prune.ech "--ech"
    ++ lib.optional cfg.prune.accounts "--accounts"
    ++ lib.optional cfg.prune.cas "--cas"
    ++ lib.optional cfg.prune.accountKeys "--account-keys"
    ++ lib.optional cfg.prune.includeValid "--include-valid"
    ++ lib.concatMap (id: [
      "--except"
      id
    ]) cfg.prune.except
    ++ [ "--yes" ];
in
{
  # Lets the same module be imported more than once.
  key = toString ./controller.nix;
  _file = ./controller.nix;

  options.services.gibcert =
    (gibcertLib.mkConfigOptions {
      enableSystemdCredentials = true;
      enableReloadServices = true;
    })
    // {
      enable = mkEnableOption "gibcert declarative TLS certificate manager";

      package = mkOption {
        type = types.package;
        default = defaultPackage;
        defaultText = lib.literalExpression "pkgs.gibcert";
        description = "The gibcert package to use.";
      };

      manageEtcConfig = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Link the generated configuration to `/etc/gibcert/gibcert.scfg` via
          `environment.etc` so interactive `gibcert` commands find it by default.
        '';
      };

      validateConfig = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Validate the generated `gibcert.scfg` at build time using
          `gibcert check --no-preflight`.
        '';
      };

      stateDir = mkOption {
        type = types.str;
        default = "/var/lib/gibcert";
        description = "Canonical state directory passed via `--state-dir`.";
      };

      deployStateDir = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/lib/gibcert-deploy";
        description = ''
          Separate deploy tracking state directory passed via `--deploy-state-dir`.
          Defaults to `/var/lib/gibcert-deploy` when `privilegeSeparation.enable`
          is true, and `<stateDir>/deploys` otherwise.
        '';
      };

      logFormat = mkOption {
        type = types.enum [
          "text"
          "json"
        ];
        default = "text";
        description = "Log format passed via `--log-format`.";
      };

      syslog = mkOption {
        type = types.bool;
        default = false;
        description = "Also send logs to syslog (`--syslog`).";
      };

      verbose = mkOption {
        type = types.bool;
        default = true;
        description = "Pass `--verbose` to scheduled `renew` and `deploy` runs.";
      };

      maxJitter = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "5m";
        description = "Maximum per-certificate ACME renewal jitter (`--max-jitter`).";
      };

      noJitter = mkOption {
        type = types.bool;
        default = false;
        description = "Disable per-certificate ACME renewal jitter (`--no-jitter`).";
      };

      extraPackages = mkOption {
        type = types.listOf types.package;
        default = [ ];
        description = ''
          Additional packages placed on `PATH` for gibcert services (for custom
          deploy hooks, secret commands, or DNS tools).
        '';
      };

      extraLoadCredentials = mkOption {
        type = types.attrsOf types.str;
        default = { };
        example = {
          powerdns-api-key = "/run/secrets/powerdns-api-key";
        };
        description = ''
          Extra systemd `LoadCredential=<name>:<path>` entries attached to the
          issuer service (for raw `systemdCredential` references or `extraConfig`).
        '';
      };

      timer = {
        enable = mkOption {
          type = types.bool;
          default = true;
          description = "Enable the periodic `gibcert.timer` systemd timer.";
        };

        onCalendar = mkOption {
          type = types.str;
          default = "*-*-* 03:17:00";
          description = "systemd `OnCalendar=` schedule for certificate renewal.";
        };

        randomizedDelaySec = mkOption {
          type = types.str;
          default = "6h";
          description = "systemd `RandomizedDelaySec=` for the renewal timer.";
        };

        persistent = mkOption {
          type = types.bool;
          default = true;
          description = "systemd `Persistent=` setting for the renewal timer.";
        };
      };

      echTimer = {
        enable = mkOption {
          type = types.bool;
          default = gibcertLib.echNeedsFrequentTimer cfg;
          defaultText = lib.literalExpression "true when any ECH block rotates or expires retiring keys faster than 24h";
          description = ''
            Enable a dedicated `gibcert-ech.timer` running `gibcert ech reconcile`
            on a shorter cadence for fast ECH key rotation and retiring-key purges.
          '';
        };

        onCalendar = mkOption {
          type = types.str;
          default = "hourly";
          description = "systemd `OnCalendar=` schedule for ECH reconciliation.";
        };

        randomizedDelaySec = mkOption {
          type = types.str;
          default = "5m";
          description = "systemd `RandomizedDelaySec=` for the ECH timer.";
        };

        persistent = mkOption {
          type = types.bool;
          default = true;
          description = "systemd `Persistent=` setting for the ECH timer.";
        };
      };

      prune = {
        enable = mkEnableOption "periodic unattended `gibcert prune --yes` timer";

        onCalendar = mkOption {
          type = types.str;
          default = "weekly";
          description = "systemd `OnCalendar=` schedule for pruning stale state.";
        };

        certs = mkOption {
          type = types.bool;
          default = true;
          description = "Prune expired/revoked/unreadable orphaned certificates (`--certs`).";
        };

        ech = mkOption {
          type = types.bool;
          default = false;
          description = "Prune orphaned ECH state (`--ech`).";
        };

        accounts = mkOption {
          type = types.bool;
          default = false;
          description = "Prune unused local ACME accounts (`--accounts`, local state only).";
        };

        cas = mkOption {
          type = types.bool;
          default = false;
          description = "Prune unused local CAs (`--cas`).";
        };

        accountKeys = mkOption {
          type = types.bool;
          default = true;
          description = "Prune superseded archived account keys (`--account-keys`).";
        };

        includeValid = mkOption {
          type = types.bool;
          default = false;
          description = "With `certs = true`, also prune still-valid orphaned certificates (`--include-valid`).";
        };

        except = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Item IDs to keep (`--except ID`).";
        };
      };

      privilegeSeparation = {
        enable = mkEnableOption ''
          privilege-separated two-phase mode (`gibcert-issue.service` as an
          unprivileged user with DNS/EAB credentials, plus `gibcert-deploy.service`
          with read-only canonical state and zero issuer credentials)
        '';

        user = mkOption {
          type = types.str;
          default = "gibcert";
          description = "Unprivileged system user for `gibcert-issue.service`.";
        };

        group = mkOption {
          type = types.str;
          default = "gibcert";
          description = "System group for `gibcert-issue.service`.";
        };

        issuerServiceConfig = mkOption {
          type = types.attrsOf types.anything;
          default = { };
          description = "Additional `serviceConfig` overrides for `gibcert-issue.service` (and ECH issuer units).";
        };

        deployerServiceConfig = mkOption {
          type = types.attrsOf types.anything;
          default = { };
          description = "Additional `serviceConfig` overrides for `gibcert-deploy.service` (and ECH deploy units).";
        };
      };

      serviceConfig = mkOption {
        type = types.attrsOf types.anything;
        default = { };
        description = "Additional systemd `serviceConfig` overrides for single-service `gibcert.service`.";
      };

      configFile = mkOption {
        type = types.path;
        readOnly = true;
        default = configFile;
        description = "Store path of the generated (and validated) `gibcert.scfg` file.";
      };

      resolved = mkOption {
        type = types.attrsOf types.anything;
        readOnly = true;
        default = gibcertLib.resolvePaths cfg;
        description = ''
          Read-only view of resolved certificate and ECH deploy paths (with
          group inheritance merged and `{cert}`/`{name}` templates expanded),
          for referencing deployed files from other NixOS service modules.
        '';
      };
    };

  config = mkIf cfg.enable (mkMerge [
    {
      assertions = [
        {
          assertion = builtins.length credNames == builtins.length (lib.unique credNames);
          message = "services.gibcert: duplicate systemd credential name detected across credentialFile and extraLoadCredentials";
        }
        {
          assertion =
            !cfg.prune.enable
            || (
              cfg.prune.certs || cfg.prune.ech || cfg.prune.accounts || cfg.prune.cas || cfg.prune.accountKeys
            );
          message = "services.gibcert.prune: at least one category (certs, ech, accounts, cas, accountKeys) must be enabled";
        }
        {
          assertion = !cfg.prune.includeValid || cfg.prune.certs;
          message = "services.gibcert.prune.includeValid requires services.gibcert.prune.certs = true";
        }
      ];

      environment.systemPackages = [ cliPackage ];

      environment.etc."gibcert/gibcert.scfg" = mkIf cfg.manageEtcConfig {
        source = configFile;
      };

      # Ensure non-default state directories exist with appropriate ownership.
      systemd.tmpfiles.rules =
        lib.optional (cfg.stateDir != "/var/lib/gibcert" || cfg.privilegeSeparation.enable) (
          let
            owner = if cfg.privilegeSeparation.enable then cfg.privilegeSeparation.user else "root";
            group = if cfg.privilegeSeparation.enable then cfg.privilegeSeparation.group else "root";
          in
          "d ${cfg.stateDir} 0755 ${owner} ${group} -"
        )
        # StateDirectory= only fixes ownership recursively when the top-level
        # directory has the wrong owner, which the rule above prevents. Hand
        # over existing root-owned state when switching to two-phase mode.
        ++ lib.optional cfg.privilegeSeparation.enable "Z ${cfg.stateDir} - ${cfg.privilegeSeparation.user} ${cfg.privilegeSeparation.group} -"
        ++ lib.optional (effectiveDeployStateDir != null) ("d ${effectiveDeployStateDir} 0755 root root -");

      systemd.timers.gibcert = mkIf cfg.timer.enable {
        description = "Renew and deploy gibcert certificates";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnCalendar = cfg.timer.onCalendar;
          RandomizedDelaySec = cfg.timer.randomizedDelaySec;
          Persistent = cfg.timer.persistent;
          Unit = "gibcert.service";
        };
      };

      systemd.timers.gibcert-ech = mkIf cfg.echTimer.enable {
        description = "Reconcile gibcert ECH keys, deployments, and DNS records";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnCalendar = cfg.echTimer.onCalendar;
          RandomizedDelaySec = cfg.echTimer.randomizedDelaySec;
          Persistent = cfg.echTimer.persistent;
          Unit = "gibcert-ech.service";
        };
      };

      systemd.services.gibcert-prune = mkIf cfg.prune.enable {
        description = "Prune stale gibcert local state";
        path = [ pkgs.coreutils ];
        serviceConfig =
          baseHardening
          // {
            Type = "oneshot";
            ExecStart = execCmd ([ "prune" ] ++ pruneFlags);
          }
          # Pruning also removes root-owned deploy records. Running as the
          # issuer user keeps new state files owned by it, and the read-only
          # file system limits what CAP_DAC_OVERRIDE can write to.
          // lib.optionalAttrs cfg.privilegeSeparation.enable {
            User = cfg.privilegeSeparation.user;
            Group = cfg.privilegeSeparation.group;
            AmbientCapabilities = [ "CAP_DAC_OVERRIDE" ];
            CapabilityBoundingSet = [ "CAP_DAC_OVERRIDE" ];
            ProtectSystem = "strict";
            ProtectHome = true;
            ReadWritePaths = [
              cfg.stateDir
              effectiveDeployStateDir
            ];
          }
          // lib.optionalAttrs (cfg.stateDir == "/var/lib/gibcert") {
            StateDirectory = "gibcert";
          };
      };

      systemd.timers.gibcert-prune = mkIf cfg.prune.enable {
        description = "Periodically prune stale gibcert local state";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnCalendar = cfg.prune.onCalendar;
          Persistent = true;
          Unit = "gibcert-prune.service";
        };
      };
    }

    # Mode A: Single-service setup (default).
    (mkIf (!cfg.privilegeSeparation.enable) {
      systemd.services.gibcert = {
        description = "Renew and deploy gibcert certificates";
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        path = singleServicePath;
        serviceConfig =
          baseHardening
          // {
            Type = "oneshot";
            ExecStart = execCmd ([ "renew" ] ++ renewFlags);
            CacheDirectory = "gibcert";
            RuntimeDirectory = "gibcert";
          }
          // lib.optionalAttrs (cfg.stateDir == "/var/lib/gibcert") {
            StateDirectory = "gibcert";
          }
          // lib.optionalAttrs (loadCredentials != [ ]) {
            LoadCredential = loadCredentials;
          }
          // cfg.serviceConfig;
      };

      systemd.services.gibcert-ech = mkIf cfg.echTimer.enable {
        description = "Reconcile gibcert ECH keys, deployments, and DNS";
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        path = singleServicePath;
        serviceConfig =
          baseHardening
          // {
            Type = "oneshot";
            ExecStart = execCmd [
              "ech"
              "reconcile"
              "--all"
            ];
            CacheDirectory = "gibcert";
            RuntimeDirectory = "gibcert";
          }
          // lib.optionalAttrs (cfg.stateDir == "/var/lib/gibcert") {
            StateDirectory = "gibcert";
          }
          // lib.optionalAttrs (loadCredentials != [ ]) {
            LoadCredential = loadCredentials;
          }
          // cfg.serviceConfig;
      };
    })

    # Mode B: Privilege-separated two-phase setup (issuer + deployer).
    (mkIf cfg.privilegeSeparation.enable {
      users.users.${cfg.privilegeSeparation.user} = {
        isSystemUser = true;
        group = cfg.privilegeSeparation.group;
        description = "gibcert unprivileged certificate issuer";
      };

      users.groups.${cfg.privilegeSeparation.group} = { };

      systemd.services.gibcert-issue = {
        description = "Issue and renew gibcert certificates (unprivileged issuer phase)";
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        path = issuerPath;
        serviceConfig =
          issuerServiceBase
          // {
            ExecStart = execCmd (
              [
                "renew"
                "--no-deploy"
              ]
              ++ renewFlags
            );
          }
          // cfg.privilegeSeparation.issuerServiceConfig;
      };

      systemd.services.gibcert-deploy = {
        description = "Deploy stored gibcert material (read-only canonical state)";
        after = [ "gibcert-issue.service" ];
        path = deployerPath;
        serviceConfig =
          deployerServiceBase
          // {
            ExecStart = execCmd (
              [
                "deploy"
                "--all"
              ]
              ++ lib.optional cfg.verbose "--verbose"
            );
          }
          // cfg.privilegeSeparation.deployerServiceConfig;
      };

      # Follow-up pass for ECH blocks that have both deploy and DNS targets:
      # publishes DNS records and promotes newly staged keys after deploy completes.
      systemd.services.gibcert-ech-publish = mkIf hasECHDeployAndDNS {
        description = "Publish staged gibcert ECH keys to DNS after deployment";
        wants = [ "network-online.target" ];
        after = [
          "network-online.target"
          "gibcert-deploy.service"
          "gibcert-ech-deploy.service"
        ];
        path = issuerPath;
        serviceConfig =
          issuerServiceBase
          // {
            ExecStart = execCmd [
              "ech"
              "reconcile"
              "--no-deploy"
              "--all"
            ];
          }
          // cfg.privilegeSeparation.issuerServiceConfig;
      };

      # Coordinator service invoked by gibcert.timer (or `systemctl start gibcert`)
      # so issue -> deploy (-> ech-publish) run sequentially while each phase
      # remains independently runnable and isolated.
      systemd.services.gibcert = mkCoordinator "Coordinate two-phase gibcert issuance and deployment" (
        [
          "gibcert-issue.service"
          "gibcert-deploy.service"
        ]
        ++ lib.optional hasECHDeployAndDNS "gibcert-ech-publish.service"
      );

      systemd.services.gibcert-ech-stage = mkIf cfg.echTimer.enable {
        description = "Stage gibcert ECH rotations (unprivileged issuer phase)";
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        path = issuerPath;
        serviceConfig =
          issuerServiceBase
          // {
            ExecStart = execCmd [
              "ech"
              "reconcile"
              "--no-deploy"
              "--all"
            ];
          }
          // cfg.privilegeSeparation.issuerServiceConfig;
      };

      systemd.services.gibcert-ech-deploy = mkIf cfg.echTimer.enable {
        description = "Deploy stored gibcert ECH material (read-only canonical state)";
        after = [ "gibcert-ech-stage.service" ];
        path = deployerPath;
        serviceConfig =
          deployerServiceBase
          // {
            ExecStart = execCmd (
              [
                "ech"
                "deploy"
                "--all"
              ]
              ++ lib.optional cfg.verbose "--verbose"
            );
          }
          // cfg.privilegeSeparation.deployerServiceConfig;
      };

      systemd.services.gibcert-ech = mkIf cfg.echTimer.enable (
        mkCoordinator "Coordinate two-phase gibcert ECH reconciliation" (
          [
            "gibcert-ech-stage.service"
            "gibcert-ech-deploy.service"
          ]
          ++ lib.optional hasECHDeployAndDNS "gibcert-ech-publish.service"
        )
      );
    })
  ]);
}
