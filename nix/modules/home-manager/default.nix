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

# Home Manager module for per-user gibcert configuration and scheduled renewals.
#
# Supports Linux (XDG config + systemd user services/timers) and macOS
# (~/Library/Application Support/gibcert/gibcert.scfg + launchd user agents).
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

  configFile = gibcertLib.mkValidatedConfigFile {
    inherit pkgs;
    gibcert = cfg.package;
    config = cfg;
    validate = cfg.validateConfig;
  };

  globalFlags = [
    "--config"
    "${configFile}"
  ]
  ++ lib.optionals (cfg.stateDir != null) [
    "--state-dir"
    cfg.stateDir
  ]
  ++ lib.optionals (cfg.deployStateDir != null) [
    "--deploy-state-dir"
    cfg.deployStateDir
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

  renewArgv = [ (lib.getExe cfg.package) ] ++ globalFlags ++ [ "renew" ] ++ renewFlags;
  echArgv = [
    (lib.getExe cfg.package)
  ]
  ++ globalFlags
  ++ [
    "ech"
    "reconcile"
    "--all"
  ];

  servicePackages = [
    pkgs.bash
    pkgs.coreutils
  ]
  ++ lib.optional (gibcertLib.needsSSH cfg) pkgs.openssh
  ++ lib.optional (gibcertLib.needsNsupdate cfg) pkgs.bind.dnsutils
  ++ cfg.extraPackages;

  servicePath =
    lib.makeBinPath servicePackages
    + lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ":/usr/bin:/bin:/usr/sbin:/sbin";
in
{
  # Lets the same module be imported more than once.
  key = toString ./default.nix;
  _file = ./default.nix;

  options.services.gibcert =
    (gibcertLib.mkConfigOptions {
      enableSystemdCredentials = false;
      enableReloadServices = false;
    })
    // {
      enable = mkEnableOption "gibcert user-level TLS certificate manager";

      package = mkOption {
        type = types.package;
        default = defaultPackage;
        defaultText = lib.literalExpression "pkgs.gibcert";
        description = "The gibcert package to install and run.";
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
        type = types.nullOr types.str;
        default = null;
        description = ''
          Optional override for `--state-dir`. When null, gibcert uses the
          platform user default (`$XDG_STATE_HOME/gibcert` on Linux or
          `~/Library/Application Support/gibcert/state` on macOS).
        '';
      };

      deployStateDir = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional override for `--deploy-state-dir`.";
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
        description = "Pass `--verbose` to scheduled renewal runs.";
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
        description = "Additional packages added to `PATH` for the scheduled user service.";
      };

      timer = {
        enable = mkOption {
          type = types.bool;
          default = true;
          description = "Enable the periodic renewal timer (systemd user timer on Linux, launchd agent on macOS).";
        };

        onCalendar = mkOption {
          type = types.str;
          default = "*-*-* 03:17:00";
          description = "systemd `OnCalendar=` schedule (Linux).";
        };

        randomizedDelaySec = mkOption {
          type = types.str;
          default = "6h";
          description = "systemd `RandomizedDelaySec=` delay (Linux).";
        };

        persistent = mkOption {
          type = types.bool;
          default = true;
          description = "systemd `Persistent=` setting (Linux).";
        };

        startCalendarInterval = mkOption {
          type = types.listOf (types.attrsOf types.int);
          default = [
            {
              Hour = 3;
              Minute = 17;
            }
          ];
          description = "launchd `StartCalendarInterval` schedule (macOS).";
        };
      };

      echTimer = {
        enable = mkOption {
          type = types.bool;
          default = gibcertLib.echNeedsFrequentTimer cfg;
          defaultText = lib.literalExpression "true when any ECH block rotates or expires retiring keys faster than 24h";
          description = "Enable a dedicated timer running `gibcert ech reconcile --all` on a shorter cadence.";
        };

        onCalendar = mkOption {
          type = types.str;
          default = "hourly";
          description = "systemd `OnCalendar=` schedule for ECH reconciliation (Linux).";
        };

        randomizedDelaySec = mkOption {
          type = types.str;
          default = "5m";
          description = "systemd `RandomizedDelaySec=` for the ECH timer (Linux).";
        };

        persistent = mkOption {
          type = types.bool;
          default = true;
          description = "systemd `Persistent=` setting for the ECH timer (Linux).";
        };

        interval = mkOption {
          type = types.ints.positive;
          default = 3600;
          description = "launchd `StartInterval` in seconds for ECH reconciliation (macOS).";
        };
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
        description = "Read-only view of resolved certificate and ECH deploy paths.";
      };
    };

  config = mkIf cfg.enable (mkMerge [
    {
      home.packages = [ cfg.package ];
    }

    (mkIf pkgs.stdenv.hostPlatform.isLinux {
      xdg.configFile."gibcert/gibcert.scfg".source = configFile;

      systemd.user.services.gibcert = mkIf cfg.timer.enable {
        Unit = {
          Description = "Renew and deploy gibcert certificates";
          After = [ "network-online.target" ];
        };
        Service = {
          Type = "oneshot";
          ExecStart = lib.escapeShellArgs renewArgv;
          Environment = [ "PATH=${servicePath}" ];
        };
      };

      systemd.user.timers.gibcert = mkIf cfg.timer.enable {
        Unit = {
          Description = "Renew and deploy gibcert certificates";
        };
        Timer = {
          OnCalendar = cfg.timer.onCalendar;
          RandomizedDelaySec = cfg.timer.randomizedDelaySec;
          Persistent = cfg.timer.persistent;
          Unit = "gibcert.service";
        };
        Install = {
          WantedBy = [ "timers.target" ];
        };
      };

      systemd.user.services.gibcert-ech = mkIf cfg.echTimer.enable {
        Unit = {
          Description = "Reconcile gibcert ECH keys, deployments, and DNS";
          After = [ "network-online.target" ];
        };
        Service = {
          Type = "oneshot";
          ExecStart = lib.escapeShellArgs echArgv;
          Environment = [ "PATH=${servicePath}" ];
        };
      };

      systemd.user.timers.gibcert-ech = mkIf cfg.echTimer.enable {
        Unit = {
          Description = "Reconcile gibcert ECH keys, deployments, and DNS";
        };
        Timer = {
          OnCalendar = cfg.echTimer.onCalendar;
          RandomizedDelaySec = cfg.echTimer.randomizedDelaySec;
          Persistent = cfg.echTimer.persistent;
          Unit = "gibcert-ech.service";
        };
        Install = {
          WantedBy = [ "timers.target" ];
        };
      };
    })

    (mkIf pkgs.stdenv.hostPlatform.isDarwin {
      home.file."Library/Application Support/gibcert/gibcert.scfg".source = configFile;

      launchd.agents.gibcert = mkIf cfg.timer.enable {
        enable = true;
        config = {
          ProgramArguments = renewArgv;
          StartCalendarInterval = cfg.timer.startCalendarInterval;
          EnvironmentVariables = {
            PATH = servicePath;
          };
          StandardOutPath = "${config.home.homeDirectory}/Library/Logs/gibcert.log";
          StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/gibcert.log";
        };
      };

      launchd.agents.gibcert-ech = mkIf cfg.echTimer.enable {
        enable = true;
        config = {
          ProgramArguments = echArgv;
          StartInterval = cfg.echTimer.interval;
          EnvironmentVariables = {
            PATH = servicePath;
          };
          StandardOutPath = "${config.home.homeDirectory}/Library/Logs/gibcert-ech.log";
          StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/gibcert-ech.log";
        };
      };
    })
  ]);
}
