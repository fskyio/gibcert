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

# End-to-end NixOS VM test for the controller module in privilege-separated
# two-phase mode: local CA issuance, templated group deploys, coalesced
# reloadServices, ECH deploy, timer wiring, and interactive CLI wrapper.
{ self, pkgs }:

pkgs.testers.runNixOSTest {
  name = "gibcert-nixos-two-phase";

  nodes.machine =
    { config, pkgs, ... }:
    {
      imports = [ self.nixosModules.gibcert ];

      users.groups.dummyweb = { };

      systemd.tmpfiles.rules = [
        "d /var/lib/dummyweb 0750 root dummyweb -"
        "d /var/lib/dummyweb/tls 0750 root dummyweb -"
        "d /var/lib/dummyweb/ech 0750 root dummyweb -"
      ];

      # Dummy consumer service to verify coalesced `reloadServices`.
      systemd.services.dummy-web = {
        description = "Dummy web service for gibcert reload verification";
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "simple";
          ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
          ExecReload = "${pkgs.bash}/bin/bash -c 'echo reloaded >> /run/dummy-web-reloads.log'";
        };
      };

      services.gibcert = {
        enable = true;
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert;
        privilegeSeparation.enable = true;
        noJitter = true;

        cas.internal = {
          type = "local";
          commonName = "NixOS Test Local CA";
        };

        groups.web = {
          ca = "internal";
          deploys.dummyweb = {
            fullchain = "/var/lib/dummyweb/tls/{cert}/fullchain.pem";
            key = "/var/lib/dummyweb/tls/{cert}/privkey.pem";
            owner = "root";
            group = "dummyweb";
            mode = "0640";
          };
          reloadServices = [ "dummy-web.service" ];
        };

        certificates = {
          "alpha.internal" = {
            groups = [ "web" ];
            names = [ "alpha.internal" ];
          };
          "beta.internal" = {
            groups = [ "web" ];
            names = [ "beta.internal" ];
            requires = [ "alpha.internal" ];
          };
        };

        ech.edge = {
          publicName = "alpha.internal";
          rotate = {
            every = "6h";
            gracePeriod = "2h";
          };
          deploys.dummyweb = {
            current = "/var/lib/dummyweb/ech/current.ech";
            previous = "/var/lib/dummyweb/ech/previous.ech";
            owner = "root";
            group = "dummyweb";
            mode = "0640";
          };
          reloadServices = [ "dummy-web.service" ];
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("dummy-web.service")

    # Config link and timers are wired up by default.
    machine.succeed("test -L /etc/gibcert/gibcert.scfg")
    machine.succeed("gibcert check")
    machine.succeed("systemctl is-enabled gibcert.timer")
    machine.succeed("systemctl is-enabled gibcert-ech.timer")

    # Phase 1 alone: issuer runs unprivileged and never writes deploy targets.
    machine.succeed("systemctl start gibcert-issue.service")
    machine.succeed("test -f /var/lib/gibcert/certs/alpha.internal/fullchain.pem")
    machine.succeed("test -f /var/lib/gibcert/certs/beta.internal/fullchain.pem")
    machine.succeed("test ! -e /var/lib/dummyweb/tls/alpha.internal/fullchain.pem")
    machine.succeed("test ! -e /run/dummy-web-reloads.log")

    # Canonical state is owned by the unprivileged issuer user.
    owner = machine.succeed("stat -c '%U:%G' /var/lib/gibcert/certs/alpha.internal/privkey.pem").strip()
    assert owner == "gibcert:gibcert", f"unexpected canonical key owner: {owner}"

    # Phase 2 alone: deployer installs certs and ECH with read-only canonical
    # state and triggers a single coalesced reload of dummy-web.service.
    machine.succeed("systemctl start gibcert-deploy.service")
    machine.succeed("test -f /var/lib/dummyweb/tls/alpha.internal/fullchain.pem")
    machine.succeed("test -f /var/lib/dummyweb/tls/beta.internal/privkey.pem")
    machine.succeed("test -f /var/lib/dummyweb/ech/current.ech")
    machine.succeed("test -f /var/lib/dummyweb/ech/previous.ech")

    mode_group = machine.succeed("stat -c '%a %U:%G' /var/lib/dummyweb/tls/alpha.internal/privkey.pem").strip()
    assert mode_group == "640 root:dummyweb", f"unexpected deployed key attrs: {mode_group}"

    reload_count = machine.succeed("wc -l < /run/dummy-web-reloads.log").strip()
    assert reload_count == "1", f"expected 1 coalesced reload, got {reload_count}"

    # Interactive CLI wrapper automatically sees the separate deploy-state-dir.
    cert_list = machine.succeed("gibcert list")
    assert "alpha.internal" in cert_list and "ok" in cert_list, f"unexpected list output:\n{cert_list}"
    ech_list = machine.succeed("gibcert ech list")
    assert "edge" in ech_list, f"unexpected ech list output:\n{ech_list}"

    # Coordinated two-phase unit is idempotent and does not reload again.
    machine.succeed("systemctl start gibcert.service")
    reload_count_after = machine.succeed("wc -l < /run/dummy-web-reloads.log").strip()
    assert reload_count_after == "1", f"unexpected extra reload: {reload_count_after}"
  '';
}
