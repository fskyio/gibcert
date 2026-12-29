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

# NixOS VM test for enabling privilege separation on an existing single-service
# installation, reporting failed phases, and pruning in two-phase mode.
{ self, pkgs }:

let
  mkCert = name: {
    ca = "internal";
    names = [ name ];
    deploys.web = {
      fullchain = "/var/lib/web/${name}/fullchain.pem";
      key = "/var/lib/web/${name}/privkey.pem";
      mode = "0640";
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "gibcert-nixos-privilege-separation";

  nodes.machine =
    { lib, pkgs, ... }:
    {
      imports = [ self.nixosModules.gibcert ];

      services.gibcert = {
        enable = true;
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert;
        noJitter = true;
        cas.internal.type = "local";
        certificates = {
          "alpha.internal" = mkCert "alpha.internal";
          "beta.internal" = mkCert "beta.internal";
        };
      };

      specialisation = {
        split.configuration.services.gibcert.privilegeSeparation.enable = true;

        # Also drops beta.internal, leaving its state to be pruned.
        pruned.configuration.services.gibcert = {
          privilegeSeparation.enable = true;
          prune = {
            enable = true;
            includeValid = true;
          };
          certificates = lib.mkForce { "alpha.internal" = mkCert "alpha.internal"; };
        };
      };
    };

  testScript = ''
    def switch_to(name):
        machine.succeed(f"/run/booted-system/specialisation/{name}/bin/switch-to-configuration test")

    key = "/var/lib/gibcert/certs/alpha.internal/privkey.pem"

    machine.wait_for_unit("multi-user.target")

    with subtest("single-service state is handed over to the issuer user"):
        machine.succeed("systemctl start gibcert.service")
        before = machine.succeed(f"sha256sum {key}")
        owner = machine.succeed(f"stat -c %U {key}").strip()
        assert owner == "root", f"unexpected owner before switching: {owner}"

        switch_to("split")
        machine.succeed("systemctl start gibcert.service")
        owner = machine.succeed(f"stat -c %U {key}").strip()
        assert owner == "gibcert", f"unexpected owner after switching: {owner}"
        assert machine.succeed(f"sha256sum {key}") == before, "certificate was reissued"

    with subtest("a failed phase fails the coordinator without stopping deployment"):
        machine.succeed("chown root:root /var/lib/gibcert/gibcert.lock")
        machine.succeed("rm /var/lib/web/alpha.internal/fullchain.pem")
        machine.fail("systemctl start gibcert.service")
        machine.succeed("systemctl is-failed gibcert-issue.service")
        machine.succeed("test -f /var/lib/web/alpha.internal/fullchain.pem")
        machine.succeed("chown gibcert:gibcert /var/lib/gibcert/gibcert.lock")
        machine.succeed("systemctl start gibcert.service")

    with subtest("prune removes canonical state and root-owned deploy records"):
        machine.succeed("test -f /var/lib/gibcert-deploy/certs/beta.internal.json")
        switch_to("pruned")
        machine.succeed("systemctl start gibcert-prune.service")
        machine.succeed("test ! -e /var/lib/gibcert/certs/beta.internal")
        machine.succeed("test ! -e /var/lib/gibcert-deploy/certs/beta.internal.json")
        machine.succeed("test -f /var/lib/gibcert-deploy/certs/alpha.internal.json")
        machine.succeed("systemctl start gibcert.service")
  '';
}
