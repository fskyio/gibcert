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
    types
    ;

  cfg = config.services.gibcert-receive;

  defaultPackage =
    if pkgs ? gibcert-receive then
      pkgs.gibcert-receive
    else if self != null then
      self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert-receive
    else if pkgs ? gibcert then
      pkgs.gibcert
    else
      throw "services.gibcert-receive.package must be set (or apply the gibcert overlay)";

  # Escape a forced command for OpenSSH authorized_keys `command="..."`.
  # Each argv element is shell-quoted with single quotes; any literal double
  # quotes inside hook strings are escaped for OpenSSH's double-quoted option.
  escapeAuthorizedKeyCommand = cmd: lib.replaceStrings [ ''"'' ] [ ''\"'' ] cmd;

  mkForcedCommand =
    policy:
    let
      argv = [
        (lib.getExe' cfg.package "gibcert-receive")
      ]
      ++ lib.concatMap (d: [
        "--allow-dir"
        d
      ]) policy.allowDirs
      ++ lib.optional policy.noHooks "--no-hooks"
      ++ lib.concatMap (h: [
        "--allow-hook"
        h
      ]) policy.allowHooks;
    in
    lib.escapeShellArgs argv;

  mkAuthorizedKeyLine =
    policy: key:
    let
      options = [
        "restrict"
      ]
      ++ policy.extraSSHOptions
      ++ [ ''command="${escapeAuthorizedKeyCommand (mkForcedCommand policy)}"'' ];
    in
    "${lib.concatStringsSep "," options} ${key}";

  allAuthorizedKeys = lib.concatLists (
    lib.mapAttrsToList (_: policy: map (mkAuthorizedKeyLine policy) policy.authorizedKeys) cfg.policies
  );

  hasNewline = s: lib.hasInfix "\n" s || lib.hasInfix "\r" s;

  policySubmodule = types.submodule {
    options = {
      authorizedKeys = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... gibcert-controller" ];
        description = ''
          SSH public keys authorized under this receiver policy. Each key is
          automatically prefixed with `restrict,command="gibcert-receive ..."`.
        '';
      };

      allowDirs = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "/var/lib/nginx/tls" ];
        description = ''
          Directories passed via repeatable `--allow-dir` flags. Every deployed
          file destination must resolve strictly inside one of these trees.
          At least one entry is required.
        '';
      };

      noHooks = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Pass `--no-hooks` to `gibcert-receive`, rejecting any deployment
          request carrying `before` or `after` hooks. Exactly one of `noHooks`
          and `allowHooks` must be set.
        '';
      };

      allowHooks = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "sudo -n /run/current-system/sw/bin/systemctl reload nginx" ];
        description = ''
          Exact-match hook commands permitted via repeatable `--allow-hook`
          flags. Exactly one of `noHooks` and `allowHooks` must be set.
        '';
      };

      extraSSHOptions = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ ''from="192.0.2.10"'' ];
        description = ''
          Additional OpenSSH `authorized_keys` options added alongside
          `restrict` and `command="..."`.
        '';
      };
    };
  };

  directorySubmodule = types.submodule {
    options = {
      owner = mkOption {
        type = types.str;
        default = "root";
        description = "Directory owner created via `systemd.tmpfiles.rules`.";
      };

      group = mkOption {
        type = types.str;
        example = "nginx";
        description = "Directory group (combined with setgid mode `2750` so deployed files inherit it).";
      };

      mode = mkOption {
        type = types.str;
        default = "2750";
        description = "Octal directory mode (defaults to setgid `2750`).";
      };

      grantDeployUserAccess = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Add a POSIX ACL (`u:<user>:rwx`) via `systemd-tmpfiles` so the
          unprivileged deploy user can stage and replace files inside the
          directory without belonging to the service group.
        '';
      };
    };
  };
in
{
  # Lets the same module be imported more than once.
  key = toString ./receiver.nix;
  _file = ./receiver.nix;

  options.services.gibcert-receive = {
    enable = mkEnableOption "gibcert-receive remote SSH deployment target";

    package = mkOption {
      type = types.package;
      default = defaultPackage;
      defaultText = lib.literalExpression "pkgs.gibcert-receive";
      description = "The standalone `gibcert-receive` package to install.";
    };

    user = mkOption {
      type = types.str;
      default = "gibdeploy";
      description = "Dedicated login user that receives deployments over SSH.";
    };

    group = mkOption {
      type = types.str;
      default = "gibdeploy";
      description = "Primary group for the dedicated deploy user.";
    };

    createUser = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Create the dedicated system user and group. The user receives a
        non-nologin shell so OpenSSH can execute forced `gibcert-receive`
        commands, while `restrict,command=...` prevents interactive logins.
      '';
    };

    directories = mkOption {
      type = types.attrsOf directorySubmodule;
      default = { };
      description = ''
        Destination directories managed via `systemd-tmpfiles` with setgid
        group inheritance and optional ACL grants for the deploy user.
      '';
    };

    policies = mkOption {
      type = types.attrsOf policySubmodule;
      default = { };
      description = ''
        Named SSH receiver policies mapping authorized controller public keys
        to constrained `gibcert-receive` forced commands.
      '';
    };
  };

  config = mkIf cfg.enable {
    assertions =
      lib.concatLists (
        lib.mapAttrsToList (name: policy: [
          {
            assertion = !(policy.noHooks && policy.allowHooks != [ ]);
            message = "services.gibcert-receive.policies.${name}: `noHooks` and `allowHooks` are mutually exclusive";
          }
          # gibcert-receive accepts anything its flags do not restrict.
          {
            assertion = policy.noHooks || policy.allowHooks != [ ];
            message = "services.gibcert-receive.policies.${name}: set `noHooks = true` or list the permitted commands in `allowHooks`; otherwise the key could run any command as the deploy user";
          }
          {
            assertion = policy.allowDirs != [ ];
            message = "services.gibcert-receive.policies.${name}.allowDirs: at least one directory is required; otherwise the key could write anywhere the deploy user can";
          }
          {
            assertion = lib.all (d: lib.hasPrefix "/" d && !hasNewline d) policy.allowDirs;
            message = "services.gibcert-receive.policies.${name}.allowDirs: every entry must be an absolute path without newlines";
          }
          {
            assertion = lib.all (h: !hasNewline h) policy.allowHooks;
            message = "services.gibcert-receive.policies.${name}.allowHooks: hook commands must not contain newlines";
          }
          {
            assertion = lib.all (k: !hasNewline k) policy.authorizedKeys;
            message = "services.gibcert-receive.policies.${name}.authorizedKeys: keys must not contain newlines";
          }
        ]) cfg.policies
      )
      ++ lib.mapAttrsToList (path: _: {
        assertion = lib.hasPrefix "/" path && !hasNewline path;
        message = "services.gibcert-receive.directories: path ${builtins.toJSON path} must be an absolute path without newlines";
      }) cfg.directories;

    environment.systemPackages = [ cfg.package ];

    users.groups = mkIf cfg.createUser {
      ${cfg.group} = { };
    };

    users.users.${cfg.user} =
      (lib.optionalAttrs cfg.createUser {
        isSystemUser = true;
        group = cfg.group;
        shell = pkgs.bash;
        description = "gibcert remote deployment receiver";
      })
      // {
        openssh.authorizedKeys.keys = allAuthorizedKeys;
      };

    systemd.tmpfiles.rules = lib.concatLists (
      lib.mapAttrsToList (
        path: dirCfg:
        [
          "d ${path} ${dirCfg.mode} ${dirCfg.owner} ${dirCfg.group} -"
        ]
        # On a directory with an ACL, applying the mode above sets the ACL mask
        # to its group bits. The explicit mask restores the deploy user's write
        # access every time the rules run again.
        ++ lib.optional (
          dirCfg.grantDeployUserAccess && dirCfg.owner != cfg.user
        ) "a+ ${path} - - - - u:${cfg.user}:rwx,m::rwx"
      ) cfg.directories
    );
  };
}
