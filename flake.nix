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
  description = "Declarative ACME, local CA, DANE TLSA, and TLS ECH certificate manager";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      formatDate =
        d:
        "${builtins.substring 0 4 d}-${builtins.substring 4 2 d}-${builtins.substring 6 2 d}T${builtins.substring 8 2 d}:${builtins.substring 10 2 d}:${builtins.substring 12 2 d}Z";

      baseVersion = "0.3.0";
      version = if self ? rev then baseVersion else "${baseVersion}-dirty";
      commit = self.shortRev or self.dirtyShortRev or "unknown";
      date = if self ? lastModifiedDate then formatDate self.lastModifiedDate else "unknown";

      mkPackage =
        pkgs:
        pkgs.callPackage ./nix/package.nix {
          inherit version commit date;
        };

      mkReceivePackage =
        pkgs:
        pkgs.callPackage ./nix/package.nix {
          inherit version commit date;
          onlyReceive = true;
        };

      gibcertLib = import ./nix/lib { lib = nixpkgs.lib; };
    in
    {
      lib = gibcertLib;

      packages = forAllSystems (
        pkgs:
        let
          gibcert = mkPackage pkgs;
          gibcert-receive = mkReceivePackage pkgs;
        in
        {
          default = gibcert;
          inherit gibcert gibcert-receive;
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          gibcert = self.packages.${system}.gibcert;
          gibcert-receive = self.packages.${system}.gibcert-receive;
        in
        {
          default = {
            type = "app";
            program = nixpkgs.lib.getExe gibcert;
            meta.description = "Run gibcert";
          };
          gibcert-receive = {
            type = "app";
            program = nixpkgs.lib.getExe gibcert-receive;
            meta.description = "Run gibcert-receive";
          };
        }
      );

      overlays.default = final: _prev: {
        gibcert = mkPackage final;
        gibcert-receive = mkReceivePackage final;
      };

      nixosModules = {
        default = import ./nix/modules/nixos { inherit self; };
        gibcert = import ./nix/modules/nixos/controller.nix { inherit self; };
        gibcert-receive = import ./nix/modules/nixos/receiver.nix { inherit self; };
      };

      homeManagerModules = {
        default = import ./nix/modules/home-manager { inherit self; };
        gibcert = import ./nix/modules/home-manager { inherit self; };
      };

      darwinModules = {
        default = import ./nix/modules/darwin { inherit self; };
        gibcert = import ./nix/modules/darwin { inherit self; };
      };

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      devShells = forAllSystems (
        pkgs:
        let
          # nixpkgs ships lego v5. The importer also supports the v4 storage
          # layout, so the integration shell provides both.
          lego4 = pkgs.buildGoModule rec {
            pname = "lego4";
            version = "4.35.2";
            src = pkgs.fetchFromGitHub {
              owner = "go-acme";
              repo = "lego";
              rev = "v${version}";
              hash = "sha256-NBCvVlMDEEhlfWWG7X5T1Udg+42+ibS1Ph6F+/yrXF0=";
            };
            vendorHash = "sha256-Q85McGGSILE8BPwreCtih6my1nih9ameLKHFe1dgNWQ=";
            subPackages = [ "cmd/lego" ];
            doCheck = false;
            postInstall = "mv $out/bin/lego $out/bin/lego4";
          };
          basePackages = with pkgs; [
            go
            gnumake
            git
            curl
            nfpm
            gopls
            golangci-lint
            nixfmt
          ];
        in
        {
          default = pkgs.mkShell {
            packages = basePackages;
          };
          integration = pkgs.mkShell {
            packages =
              basePackages
              ++ (with pkgs; [
                pebble
                knot-dns
                bind
                bind.dnsutils
                pdns
                sqlite
                acme-sh
                lego
                lego4
                dehydrated
                uacme
                certbot
                caddy
                openssh
                openssl
                socat
              ]);
          };
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
        in
        {
          gibcert = self.packages.${system}.gibcert;
          gibcert-receive = self.packages.${system}.gibcert-receive;
          nix-eval = import ./nix/checks/eval.nix { inherit self pkgs nixpkgs; };
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          vm-local-ca = import ./nix/checks/vm-local-ca.nix { inherit self pkgs; };
          vm-privilege-separation = import ./nix/checks/vm-privilege-separation.nix { inherit self pkgs; };
          vm-remote-deploy = import ./nix/checks/vm-remote-deploy.nix { inherit self pkgs; };
        }
      );
    };
}
