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

# Two-node NixOS VM test verifying controller (`services.gibcert`) pushing
# certificates over OpenSSH to a remote target (`services.gibcert-receive`)
# constrained by `--allow-dir` and `--allow-hook` forced commands.
{ self, pkgs }:

let
  inherit (import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs)
    snakeOilEd25519PrivateKey
    snakeOilEd25519PublicKey
    ;
  targetHook = "touch /var/lib/targetweb/tls/.reloaded";
in
pkgs.testers.runNixOSTest {
  name = "gibcert-nixos-remote-deploy";

  nodes = {
    target =
      { pkgs, ... }:
      {
        imports = [ self.nixosModules.gibcert-receive ];

        services.openssh = {
          enable = true;
          settings = {
            PasswordAuthentication = false;
            PermitRootLogin = "no";
          };
        };

        users.groups.targetweb = { };

        services.gibcert-receive = {
          enable = true;
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert-receive;
          directories."/var/lib/targetweb/tls" = {
            group = "targetweb";
            mode = "2750";
          };
          policies.web = {
            authorizedKeys = [ snakeOilEd25519PublicKey ];
            allowDirs = [ "/var/lib/targetweb/tls" ];
            allowHooks = [ targetHook ];
          };
        };
      };

    controller =
      { pkgs, ... }:
      {
        imports = [ self.nixosModules.gibcert ];

        environment.systemPackages = [ pkgs.openssh ];

        services.gibcert = {
          enable = true;
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert;
          noJitter = true;

          cas.internal = {
            type = "local";
            commonName = "Remote Deploy Test CA";
          };

          hosts.target = {
            address = "target";
            user = "gibdeploy";
            identityFile = "/etc/gibcert/deploy_ed25519";
            knownHosts = "/etc/gibcert/known_hosts";
            timeout = "15s";
          };

          certificates."edge.internal" = {
            ca = "internal";
            names = [ "edge.internal" ];
            deploys.remote-web = {
              hosts = [ "target" ];
              fullchain = "/var/lib/targetweb/tls/fullchain.pem";
              key = "/var/lib/targetweb/tls/privkey.pem";
              mode = "0640";
              after = targetHook;
            };
          };
        };
      };
  };

  testScript = ''
    start_all()
    target.wait_for_unit("sshd.service")
    controller.wait_for_unit("multi-user.target")

    # Install the test deploy private key and target's host key on controller.
    controller.succeed("install -d -m 0755 /etc/gibcert")
    controller.succeed("install -m 0600 ${snakeOilEd25519PrivateKey} /etc/gibcert/deploy_ed25519")
    controller.succeed("ssh-keyscan -t ed25519 target > /etc/gibcert/known_hosts")

    # Dry-run host test succeeds through the forced gibcert-receive command.
    controller.succeed("gibcert host test target")

    # Run gibcert.service to issue locally and deploy over SSH to target.
    controller.succeed("systemctl start gibcert.service")

    # Verify files, setgid group inheritance, mode, and allowed hook on target.
    target.succeed("test -f /var/lib/targetweb/tls/fullchain.pem")
    target.succeed("test -f /var/lib/targetweb/tls/privkey.pem")
    target.succeed("test -f /var/lib/targetweb/tls/.reloaded")

    attrs = target.succeed("stat -c '%a %U:%G' /var/lib/targetweb/tls/privkey.pem").strip()
    assert attrs == "640 gibdeploy:targetweb", f"unexpected remote key attrs: {attrs}"

    # The deploy user keeps write access when systemd-tmpfiles runs again.
    old_cert = target.succeed("sha256sum /var/lib/targetweb/tls/fullchain.pem")
    target.shutdown()
    target.start()
    target.wait_for_unit("sshd.service")
    controller.succeed("gibcert issue --new-key edge.internal")
    controller.succeed("gibcert deploy edge.internal")
    new_cert = target.succeed("sha256sum /var/lib/targetweb/tls/fullchain.pem")
    assert new_cert != old_cert, "certificate was not redeployed after the target rebooted"

    # Verify receiver policy rejects both a disallowed path and a disallowed hook.
    ssh_cmd = "ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/gibcert/known_hosts -i /etc/gibcert/deploy_ed25519 gibdeploy@target gibcert-receive"

    bad_dir_req = '{"protocol":3,"op":"check","request":{"cert":"edge.internal","target":"evil","files":[{"kind":"cert","path":"/tmp/escape.pem","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]}}'
    status, resp = controller.execute(f"printf '%s\\n' '{bad_dir_req}' | {ssh_cmd}")
    assert status != 0 and '"ok":false' in resp and "outside allowed directories" in resp, f"receiver did not reject disallowed dir (status={status}): {resp}"

    bad_hook_req = '{"protocol":3,"op":"check","request":{"cert":"edge.internal","target":"evil","after":"id","files":[{"kind":"cert","path":"/var/lib/targetweb/tls/fullchain.pem","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]}}'
    status, resp = controller.execute(f"printf '%s\\n' '{bad_hook_req}' | {ssh_cmd}")
    assert status != 0 and '"ok":false' in resp and "not allowed by receiver policy" in resp, f"receiver did not reject disallowed hook (status={status}): {resp}"
  '';
}
