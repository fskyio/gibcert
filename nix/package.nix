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
  lib,
  buildGoModule,
  installShellFiles,
  version ? "0.3.0-dev",
  commit ? "unknown",
  date ? "unknown",
  onlyReceive ? false,
}:

let
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions (
      [
        ../go.mod
        ../go.sum
        ../cmd
        ../internal
        ../docs/man
        ../LICENSE
        ../NOTICE
      ]
      ++ lib.optionals (!onlyReceive) [
        ../contrib/completions
        ../contrib/examples
        ../etc/gibcert.scfg
      ]
    );
  };
in
buildGoModule {
  pname = if onlyReceive then "gibcert-receive" else "gibcert";
  inherit version src;

  vendorHash = "sha256-/38cFBusaOo4rbH3Vo3s9PgbJHWsFJoUHZzMubVtiCI=";

  subPackages =
    if onlyReceive then
      [ "cmd/gibcert-receive" ]
    else
      [
        "cmd/gibcert"
        "cmd/gibcert-receive"
      ];

  env.CGO_ENABLED = 0;

  ldflags = [
    "-s"
    "-w"
    "-X gitfield.org/fsky/gibcert/internal/buildinfo.Version=${version}"
    "-X gitfield.org/fsky/gibcert/internal/buildinfo.Commit=${commit}"
    "-X gitfield.org/fsky/gibcert/internal/buildinfo.Date=${date}"
    "-X gitfield.org/fsky/gibcert/internal/buildinfo.BuiltBy=nix"
  ];

  nativeBuildInputs = [ installShellFiles ];

  checkPhase = ''
    runHook preCheck
    ${
      if onlyReceive then
        "go test ./cmd/gibcert-receive ./internal/receive ./internal/deployapply ./internal/subenv"
      else
        "go test ./..."
    }
    runHook postCheck
  '';

  postInstall =
    if onlyReceive then
      ''
        installManPage docs/man/gibcert-receive.1
        install -Dm0644 -t "$out/share/doc/gibcert-receive" LICENSE NOTICE
      ''
    else
      ''
        installShellCompletion --cmd gibcert \
          --bash contrib/completions/gibcert.bash \
          --zsh contrib/completions/_gibcert \
          --fish contrib/completions/gibcert.fish

        installManPage \
          docs/man/gibcert.1 \
          docs/man/gibcert-receive.1 \
          docs/man/gibcert.scfg.5

        install -Dm0644 etc/gibcert.scfg "$out/share/doc/gibcert/gibcert.scfg"
        install -Dm0644 -t "$out/share/doc/gibcert/examples" contrib/examples/*.scfg
        install -Dm0644 LICENSE NOTICE "$out/share/doc/gibcert/"
      '';

  meta = {
    description =
      if onlyReceive then
        "Standalone remote SSH deployment receiver for gibcert"
      else
        "Declarative ACME, local CA, DANE TLSA, and TLS ECH certificate manager";
    homepage = "https://gibcert.fsky.io";
    license = lib.licenses.asl20;
    mainProgram = if onlyReceive then "gibcert-receive" else "gibcert";
    platforms = lib.platforms.unix;
  };
}
