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

# nix-darwin module for system-level gibcert configuration and launchd daemons.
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

  servicePath = "${lib.makeBinPath servicePackages}:/usr/bin:/bin:/usr/sbin:/sbin";

  darwinSystemConfigDir = "/Library/Application Support/gibcert";
  darwinSystemConfigPath = "${darwinSystemConfigDir}/gibcert.scfg";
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
      enable = mkEnableOption "gibcert declarative TLS certificate manager (nix-darwin)";

      package = mkOption {
        type = types.package;
        default = defaultPackage;
        defaultText = lib.literalExpression "pkgs.gibcert";
        description = "The gibcert package to install and run.";
      };

      manageConfigLink = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Symlink the generated configuration to
          `/Library/Application Support/gibcert/gibcert.scfg` during system
          activation so interactive `sudo gibcert` commands find it by default.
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
        default = "/Library/Application Support/gibcert/state";
        description = "Canonical state directory passed via `--state-dir`.";
      };

      deployStateDir = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional separate deploy tracking state directory passed via `--deploy-state-dir`.";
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

      logFile = mkOption {
        type = types.str;
        default = "/var/log/gibcert.log";
        description = "Log file path for `launchd.daemons.gibcert` stdout and stderr.";
      };

      extraPackages = mkOption {
        type = types.listOf types.package;
        default = [ ];
        description = "Additional packages placed on `PATH` for launchd daemons.";
      };

      timer = {
        enable = mkOption {
          type = types.bool;
          default = true;
          description = "Enable the periodic `launchd.daemons.gibcert` renewal daemon.";
        };

        startCalendarInterval = mkOption {
          type = types.listOf (types.attrsOf types.int);
          default = [
            {
              Hour = 3;
              Minute = 17;
            }
          ];
          description = "launchd `StartCalendarInterval` schedule for certificate renewal.";
        };
      };

      echTimer = {
        enable = mkOption {
          type = types.bool;
          default = gibcertLib.echNeedsFrequentTimer cfg;
          defaultText = lib.literalExpression "true when any ECH block rotates or expires retiring keys faster than 24h";
          description = "Enable a dedicated `launchd.daemons.gibcert-ech` daemon for fast ECH rotations.";
        };

        interval = mkOption {
          type = types.ints.positive;
          default = 3600;
          description = "launchd `StartInterval` in seconds for ECH reconciliation.";
        };
      };

      serviceConfig = mkOption {
        type = types.attrsOf types.anything;
        default = { };
        description = "Additional `launchd.daemons.gibcert.serviceConfig` overrides.";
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

  config = mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    system.activationScripts.postActivation.text = mkIf cfg.manageConfigLink ''
      mkdir -p ${lib.escapeShellArg darwinSystemConfigDir}
      ln -sfn ${lib.escapeShellArg "${configFile}"} ${lib.escapeShellArg darwinSystemConfigPath}
    '';

    launchd.daemons.gibcert = mkIf cfg.timer.enable {
      serviceConfig = {
        ProgramArguments = renewArgv;
        StartCalendarInterval = cfg.timer.startCalendarInterval;
        EnvironmentVariables = {
          PATH = servicePath;
        };
        StandardOutPath = cfg.logFile;
        StandardErrorPath = cfg.logFile;
      }
      // cfg.serviceConfig;
    };

    launchd.daemons.gibcert-ech = mkIf cfg.echTimer.enable {
      serviceConfig = {
        ProgramArguments = echArgv;
        StartInterval = cfg.echTimer.interval;
        EnvironmentVariables = {
          PATH = servicePath;
        };
        StandardOutPath = "/var/log/gibcert-ech.log";
        StandardErrorPath = "/var/log/gibcert-ech.log";
      };
    };
  };
}
