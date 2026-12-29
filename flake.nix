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
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          gibcert = mkPackage pkgs;
        in
        {
          default = gibcert;
          inherit gibcert;
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          gibcert = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert;
        in
        {
          default = {
            type = "app";
            program = nixpkgs.lib.getExe gibcert;
            meta.description = "Run gibcert";
          };
          gibcert-receive = {
            type = "app";
            program = "${gibcert}/bin/gibcert-receive";
            meta.description = "Run gibcert-receive";
          };
        }
      );

      overlays.default = final: _prev: {
        gibcert = mkPackage final;
      };

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      devShells = forAllSystems (
        pkgs:
        let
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
                bind.dnsutils
                pdns
                sqlite
                acme-sh
                lego
                dehydrated
                uacme
                certbot
                openssh
                openssl
                socat
              ]);
          };
        }
      );

      checks = forAllSystems (pkgs: {
        gibcert = self.packages.${pkgs.stdenv.hostPlatform.system}.gibcert;
      });
    };
}
