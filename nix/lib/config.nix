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

# Pure gibcert configuration renderer, inspector, and derivation builder.
#
# Converts evaluated gibcert options into SCFG text, resolves group deploys
# and path templates for cross-module references, inspects runtime requirements
# (credentials, webroots, privileged ports, external tools, ECH cadence), and
# validates generated configs at build time using `gibcert check --no-preflight`.
{ lib, scfg }:

let
  inherit (scfg)
    directive
    block
    raw
    toSCFG
    ;

  optDir = name: val: lib.optional (val != null) (directive name [ val ]);
  optFlag = name: cond: lib.optional cond (directive name [ ]);
  optList = name: vals: lib.optional (vals != [ ]) (directive name vals);

  # Deterministic, collision-free, <=57-char systemd credential name derived
  # from the logical config location (safe even for 62-char .onion cert names).
  makeCredentialName =
    parts:
    let
      rawName = lib.concatStringsSep "-" parts;
      sanitizeChar = c: if builtins.match "[A-Za-z0-9._-]" c != null then c else "_";
      sanitized = lib.concatStrings (map sanitizeChar (lib.stringToCharacters rawName));
      prefix = builtins.substring 0 40 sanitized;
      suffix = builtins.substring 0 8 (builtins.hashString "sha256" (builtins.toJSON parts));
    in
    "gibcert-${prefix}-${suffix}";

  renderSecretChildren =
    credName: src:
    let
      credFile = src.credentialFile or null;
      sources =
        lib.optional (src.file != null) (directive "file" [ src.file ])
        ++ lib.optional (src.systemdCredential != null) (
          directive "systemd-credential" [
            src.systemdCredential
          ]
        )
        ++ lib.optional (credFile != null) (directive "systemd-credential" [ credName ])
        ++ lib.optional (src.env != null) (directive "env" [ src.env ])
        ++ lib.optional (src.command != null) (directive "command" src.command)
        ++ lib.optional (src.value != null) (directive "value" [ src.value ]);
    in
    if builtins.length sources != 1 then
      throw "gibcert config: secret ${credName} must specify exactly one of file, credentialFile, systemdCredential, env, command, or value"
    else
      sources;

  renderKey =
    k:
    let
      children =
        optDir "type" k.type
        ++ optDir "curve" k.curve
        ++ optDir "bits" k.bits
        ++ optFlag "reuse" (k.reuse or false);
    in
    lib.optional (children != [ ]) (block "key" [ ] children);

  renderProviderRoutes =
    routes:
    if routes == null then
      [ ]
    else
      let
        entries = lib.mapAttrsToList (provider: domains: { inherit provider domains; }) routes;
        defaults = builtins.filter (e: e.domains == [ ]) entries;
        scoped = builtins.filter (e: e.domains != [ ]) entries;
      in
      map (e: directive "provider" ([ e.provider ] ++ e.domains)) (defaults ++ scoped);

  renderChallenge =
    ch:
    let
      children =
        optDir "webroot" ch.webroot
        ++ optDir "listen" ch.listen
        ++ renderProviderRoutes ch.providers
        ++ optDir "propagation-timeout" ch.propagationTimeout
        ++ optDir "alias-fqdn" ch.aliasFqdn
        ++ optDir "alias-domain" ch.aliasDomain;
    in
    [ (block "challenge" [ ch.type ] children) ];

  renderOnion =
    ownerKind: ownerName: o:
    let
      children =
        map (dir: directive "hs-dir" [ dir ]) o.hsDirs
        ++ lib.imap0 (
          idx: sk:
          block "secret-key" [ ] (
            renderSecretChildren (makeCredentialName [
              ownerKind
              ownerName
              "onion"
              (toString idx)
            ]) sk
          )
        ) o.secretKeys
        ++ map (
          caaRec:
          directive "caa" [
            caaRec.flags
            caaRec.tag
            caaRec.value
          ]
        ) o.caa;
    in
    lib.optional (children != [ ]) (block "onion" [ ] children);

  renderRenew =
    r:
    let
      children = optDir "before-expiry" r.beforeExpiry;
    in
    lib.optional (children != [ ]) (block "renew" [ ] children);

  renderCertDeploy =
    name: d:
    block "deploy" [ name ] (
      optList "host" d.hosts
      ++ optDir "cert" d.cert
      ++ optDir "chain" d.chain
      ++ optDir "fullchain" d.fullchain
      ++ optDir "credential-list" d.credentialList
      ++ optDir "key" d.key
      ++ optDir "cert-der" d.certDer
      ++ optDir "key-der" d.keyDer
      ++ optDir "owner" d.owner
      ++ optDir "group" d.group
      ++ optDir "mode" d.mode
      ++ optDir "before" d.before
      ++ optDir "after" d.after
    );

  renderReloads =
    systemctlBin: item:
    let
      serviceReloads =
        if systemctlBin == null then
          [ ]
        else
          map (unit: "${systemctlBin} try-reload-or-restart ${lib.escapeShellArg unit}") (
            item.reloadServices or [ ]
          );
    in
    map (cmd: directive "reload" [ cmd ]) (serviceReloads ++ (item.reloads or [ ]));

  renderCA =
    name: ca:
    block "ca" [ name ] (
      optDir "type" ca.type
      ++ optDir "directory" ca.directory
      ++ optDir "proxy" ca.proxy
      ++ optDir "persist-identifier" ca.persistIdentifier
      ++ optDir "profile" ca.profile
      ++ optDir "common-name" ca.commonName
      ++ optDir "valid-for" ca.validFor
      ++ lib.optionals (ca.key != null) (renderKey ca.key)
    );

  renderAccount =
    name: acct:
    let
      eabBlock = lib.optionals (acct.eab != null) [
        (block "eab"
          [ ]
          [
            (directive "kid" [ acct.eab.kid ])
            (block "hmac-key" [ ] (
              renderSecretChildren (makeCredentialName [
                "account"
                name
                "eab"
              ]) acct.eab.hmacKey
            ))
          ]
        )
      ];
    in
    block "account" [ name ] (
      optDir "ca" acct.ca ++ optDir "email" acct.email ++ optDir "proxy" acct.proxy ++ eabBlock
    );

  renderProvider =
    name: p:
    let
      reserved = [
        "type"
        "driver"
        "propagation"
        "secret"
      ];
      typedKeys =
        lib.optional (p.command != null) "command"
        ++ lib.optional (p.zone != null) "zone"
        ++ lib.optional (p.server != null) "server"
        ++ lib.optional (p.apiUrl != null) "api-url"
        ++ lib.optional (p.serverId != null) "server-id"
        ++ lib.optional (p.ttl != null) "ttl";
      badSettings = builtins.filter (k: builtins.elem k (reserved ++ typedKeys)) (
        builtins.attrNames p.settings
      );
      _ =
        if badSettings != [ ] then
          throw "gibcert config: provider ${name}: settings cannot override reserved/typed fields: ${lib.concatStringsSep ", " badSettings}"
        else
          null;
      extraFieldDirs = lib.mapAttrsToList (k: vals: directive k vals) p.settings;
      secretBlocks = lib.mapAttrsToList (
        sname: s:
        block "secret" [ sname ] (
          renderSecretChildren (makeCredentialName [
            "provider"
            name
            sname
          ]) s
        )
      ) p.secrets;
    in
    builtins.seq _ (
      block "provider" [ name ] (
        [
          (directive "type" [ p.type ])
          (directive "driver" [ p.driver ])
        ]
        ++ optDir "propagation" p.propagation
        ++ lib.optional (p.command != null) (directive "command" p.command)
        ++ optDir "zone" p.zone
        ++ optDir "server" p.server
        ++ optDir "api-url" p.apiUrl
        ++ optDir "server-id" p.serverId
        ++ optDir "ttl" p.ttl
        ++ extraFieldDirs
        ++ secretBlocks
      )
    );

  renderGroup =
    systemctlBin: name: g:
    block "group" [ name ] (
      optDir "account" g.account
      ++ optDir "ca" g.ca
      ++ optDir "profile" g.profile
      ++ optDir "preferred-chain" g.preferredChain
      ++ optDir "valid-for" g.validFor
      ++ lib.optionals (g.key != null) (renderKey g.key)
      ++ lib.optionals (g.challenge != null) (renderChallenge g.challenge)
      ++ lib.optionals (g.onion != null) (renderOnion "group" name g.onion)
      ++ lib.optionals (g.renew != null) (renderRenew g.renew)
      ++ lib.mapAttrsToList renderCertDeploy g.deploys
      ++ renderReloads systemctlBin g
    );

  renderHost =
    name: h:
    block "host" [ name ] (
      [ (directive "address" [ h.address ]) ]
      ++ optDir "user" h.user
      ++ optDir "port" h.port
      ++ optDir "identity-file" h.identityFile
      ++ optDir "known-hosts" h.knownHosts
      ++ optDir "timeout" h.timeout
      ++ optDir "remote-command" h.remoteCommand
    );

  renderTLSA =
    t:
    let
      typeDir = lib.optional (t.type != null) (
        directive "type" [
          t.type.usage
          t.type.selector
          t.type.matchingType
        ]
      );
    in
    [
      (block "tlsa" [ ] (
        renderProviderRoutes t.providers
        ++ map (p: directive "port" [ p ]) t.ports
        ++ optList "names" t.names
        ++ optDir "ttl" t.ttl
        ++ typeDir
      ))
    ];

  renderFailover =
    entries:
    let
      renderEntry =
        e:
        if (e.account != null) == (e.ca != null) then
          throw "gibcert config: failover entry must set exactly one of `account` or `ca`"
        else if e.account != null then
          directive "account" [ e.account ]
        else
          directive "ca" [ e.ca ];
    in
    lib.optional (entries != [ ]) (block "failover" [ ] (map renderEntry entries));

  renderCertificate =
    systemctlBin: name: c:
    block "certificate" [ name ] (
      optDir "account" c.account
      ++ optDir "ca" c.ca
      ++ optList "groups" c.groups
      ++ optList "requires" c.requires
      ++ optList "wants" c.wants
      ++ optList "names" c.names
      ++ optDir "valid-for" c.validFor
      ++ optDir "preferred-chain" c.preferredChain
      ++ optDir "profile" c.profile
      ++ lib.optionals (c.key != null) (renderKey c.key)
      ++ lib.optionals (c.challenge != null) (renderChallenge c.challenge)
      ++ lib.optionals (c.onion != null) (renderOnion "cert" name c.onion)
      ++ lib.optionals (c.renew != null) (renderRenew c.renew)
      ++ lib.optionals (c.tlsa != null) (renderTLSA c.tlsa)
      ++ renderFailover c.failover
      ++ lib.mapAttrsToList renderCertDeploy c.deploys
      ++ renderReloads systemctlBin c
    );

  renderECHKey =
    k:
    let
      children =
        optDir "kem" k.kem
        ++ map (
          cs:
          directive "cipher-suite" [
            cs.kdf
            cs.aead
          ]
        ) k.cipherSuites;
    in
    lib.optional (children != [ ]) (block "key" [ ] children);

  renderECHRotate =
    r:
    let
      children = optDir "every" r.every ++ optDir "grace-period" r.gracePeriod;
    in
    lib.optional (children != [ ]) (block "rotate" [ ] children);

  renderECHDNS =
    name: d:
    block "dns" [ name ] (
      [ (directive "provider" [ d.provider ]) ]
      ++ optDir "mode" d.mode
      ++ optDir "type" d.type
      ++ optDir "scheme" d.scheme
      ++ optDir "port" d.port
      ++ optDir "ttl" d.ttl
      ++ optDir "priority" d.priority
      ++ optDir "target" d.target
      ++ optList "alpn" d.alpn
      ++ optFlag "no-default-alpn" d.noDefaultAlpn
      ++ optList "ipv4hint" d.ipv4Hints
      ++ optList "ipv6hint" d.ipv6Hints
      ++ optList "names" d.names
    );

  renderECHDeploy =
    name: d:
    block "deploy" [ name ] (
      optList "host" d.hosts
      ++ optDir "current" d.current
      ++ optDir "previous" d.previous
      ++ optDir "config" d.config
      ++ optDir "config-pem" d.configPem
      ++ optDir "config-b64" d.configB64
      ++ optDir "json" d.json
      ++ optDir "owner" d.owner
      ++ optDir "group" d.group
      ++ optDir "mode" d.mode
      ++ optDir "before" d.before
      ++ optDir "after" d.after
    );

  renderECH =
    systemctlBin: name: e:
    block "ech" [ name ] (
      [ (directive "public-name" [ e.publicName ]) ]
      ++ optDir "max-name-length" e.maxNameLength
      ++ lib.optionals (e.key != null) (renderECHKey e.key)
      ++ lib.optionals (e.rotate != null) (renderECHRotate e.rotate)
      ++ lib.mapAttrsToList renderECHDNS e.dns
      ++ lib.mapAttrsToList renderECHDeploy e.deploys
      ++ renderReloads systemctlBin e
    );

  # Render an evaluated gibcert configuration attribute set into SCFG text.
  renderConfig =
    {
      config,
      systemctlBin ? null,
    }:
    let
      c = config;
      globalChallengeBlock = lib.optionals (c.globalChallenge != null) [
        (block "challenge" [ c.globalChallenge.type ] (
          optDir "webroot" c.globalChallenge.webroot ++ optDir "listen" c.globalChallenge.listen
        ))
      ];
      extraBlock = lib.optional (lib.trim (c.extraConfig or "") != "") (raw c.extraConfig);
      directives =
        map (p: directive "include" [ p ]) (c.includes or [ ])
        ++ globalChallengeBlock
        ++ lib.mapAttrsToList renderCA (c.cas or { })
        ++ lib.mapAttrsToList renderAccount (c.accounts or { })
        ++ lib.mapAttrsToList renderProvider (c.providers or { })
        ++ lib.mapAttrsToList (renderGroup systemctlBin) (c.groups or { })
        ++ lib.mapAttrsToList renderHost (c.hosts or { })
        ++ lib.mapAttrsToList (renderCertificate systemctlBin) (c.certificates or { })
        ++ lib.mapAttrsToList (renderECH systemctlBin) (c.ech or { })
        ++ extraBlock;
    in
    toSCFG directives;

  # Evaluate a standalone gibcert configuration attrset against the shared
  # option schema (for users calling lib.mkConfigFile outside NixOS/HM/darwin).
  evalConfig =
    {
      config,
      enableSystemdCredentials ? false,
      enableReloadServices ? false,
    }:
    (lib.evalModules {
      modules = [
        {
          options = import ./options.nix {
            inherit lib enableSystemdCredentials enableReloadServices;
          };
        }
        { inherit config; }
      ];
    }).config;

  # Build a store file from already-evaluated config options, optionally
  # verifying it at build time with `gibcert check --no-preflight`.
  mkValidatedConfigFile =
    {
      pkgs,
      gibcert ? pkgs.gibcert,
      config,
      name ? "gibcert.scfg",
      systemctlBin ? null,
      validate ? true,
    }:
    let
      text = renderConfig { inherit config systemctlBin; };
    in
    if !validate then
      pkgs.writeText name text
    else
      pkgs.writeTextFile {
        inherit name text;
        checkPhase = ''
          ${lib.getExe gibcert} --config "$out" check --no-preflight
        '';
      };

  # Standalone helper: evaluate a raw Nix attrset against the gibcert schema,
  # render SCFG, and validate with `gibcert check --no-preflight`.
  mkConfigFile =
    {
      pkgs,
      gibcert ? pkgs.gibcert,
      config,
      name ? "gibcert.scfg",
      validate ? true,
    }:
    mkValidatedConfigFile {
      inherit
        pkgs
        gibcert
        name
        validate
        ;
      config = evalConfig { inherit config; };
    };

  # Collect all systemd LoadCredential entries derived from `credentialFile`.
  collectCredentials =
    cfg:
    let
      acctCreds = lib.concatLists (
        lib.mapAttrsToList (
          name: acct:
          let
            cf = if acct.eab != null then acct.eab.hmacKey.credentialFile or null else null;
          in
          lib.optional (cf != null) {
            name = makeCredentialName [
              "account"
              name
              "eab"
            ];
            path = cf;
          }
        ) (cfg.accounts or { })
      );

      providerCreds = lib.concatLists (
        lib.mapAttrsToList (
          pname: p:
          lib.concatLists (
            lib.mapAttrsToList (
              sname: s:
              let
                cf = s.credentialFile or null;
              in
              lib.optional (cf != null) {
                name = makeCredentialName [
                  "provider"
                  pname
                  sname
                ];
                path = cf;
              }
            ) p.secrets
          )
        ) (cfg.providers or { })
      );

      onionCreds =
        ownerKind: attrs:
        lib.concatLists (
          lib.mapAttrsToList (
            ownerName: item:
            if item.onion == null then
              [ ]
            else
              lib.concatLists (
                lib.imap0 (
                  idx: sk:
                  let
                    cf = sk.credentialFile or null;
                  in
                  lib.optional (cf != null) {
                    name = makeCredentialName [
                      ownerKind
                      ownerName
                      "onion"
                      (toString idx)
                    ];
                    path = cf;
                  }
                ) item.onion.secretKeys
              )
          ) attrs
        );
    in
    acctCreds
    ++ providerCreds
    ++ onionCreds "group" (cfg.groups or { })
    ++ onionCreds "cert" (cfg.certificates or { });

  # Mirror internal/config/groups.go deploy merging and {cert}/{name} template
  # expansion so other NixOS/HM/darwin modules can reference deployed paths
  # cleanly (for example config.services.gibcert.resolved.certificates.<c>.deploys.<d>.fullchain).
  resolvePaths =
    cfg:
    let
      groups = cfg.groups or { };
      expandTemplate =
        certName: firstName: s:
        if s == null then
          null
        else
          lib.replaceStrings
            [ "{cert}" "{name}" ]
            [
              certName
              (if firstName == null then "{name}" else firstName)
            ]
            s;

      overlayDeploy = base: over: {
        hosts = if over.hosts != [ ] then over.hosts else base.hosts;
        cert = if over.cert != null then over.cert else base.cert;
        chain = if over.chain != null then over.chain else base.chain;
        fullchain = if over.fullchain != null then over.fullchain else base.fullchain;
        credentialList = if over.credentialList != null then over.credentialList else base.credentialList;
        key = if over.key != null then over.key else base.key;
        certDer = if over.certDer != null then over.certDer else base.certDer;
        keyDer = if over.keyDer != null then over.keyDer else base.keyDer;
        owner = if over.owner != null then over.owner else base.owner;
        group = if over.group != null then over.group else base.group;
        mode = if over.mode != null then over.mode else base.mode;
      };

      mergeDeployMap =
        acc: deploys:
        builtins.foldl' (
          m: name:
          let
            d = deploys.${name};
          in
          m
          // {
            ${name} = if m ? ${name} then overlayDeploy m.${name} d else d;
          }
        ) acc (builtins.attrNames deploys);

      resolvedCertificates = lib.mapAttrs (
        certName: cert:
        let
          firstName = if cert.names != [ ] then builtins.head cert.names else null;
          fromGroups = builtins.foldl' (
            acc: gname: if groups ? ${gname} then mergeDeployMap acc groups.${gname}.deploys else acc
          ) { } cert.groups;
          merged = mergeDeployMap fromGroups cert.deploys;
          expand = expandTemplate certName firstName;
        in
        {
          deploys = lib.mapAttrs (_: d: {
            inherit (d)
              hosts
              owner
              group
              mode
              ;
            cert = expand d.cert;
            chain = expand d.chain;
            fullchain = expand d.fullchain;
            credentialList = expand d.credentialList;
            key = expand d.key;
            certDer = expand d.certDer;
            keyDer = expand d.keyDer;
          }) merged;
        }
      ) (cfg.certificates or { });

      resolvedECH = lib.mapAttrs (_: e: {
        deploys = lib.mapAttrs (_: d: {
          inherit (d)
            hosts
            current
            previous
            config
            configPem
            configB64
            json
            owner
            group
            mode
            ;
        }) e.deploys;
      }) (cfg.ech or { });
    in
    {
      certificates = resolvedCertificates;
      ech = resolvedECH;
    };

  # Parse simple gibcert duration strings (e.g. "30d", "24h", "6h", "30m", "90s")
  # into seconds, or null if unrecognized.
  parseDurationSeconds =
    s:
    if s == null then
      null
    else
      let
        dayMatch = builtins.match "([0-9]+)d" s;
        hourMatch = builtins.match "([0-9]+)h" s;
        minMatch = builtins.match "([0-9]+)m" s;
        secMatch = builtins.match "([0-9]+)s" s;
        hmMatch = builtins.match "([0-9]+)h([0-9]+)m" s;
      in
      if dayMatch != null then
        (lib.toIntBase10 (builtins.head dayMatch)) * 86400
      else if hourMatch != null then
        (lib.toIntBase10 (builtins.head hourMatch)) * 3600
      else if minMatch != null then
        (lib.toIntBase10 (builtins.head minMatch)) * 60
      else if secMatch != null then
        lib.toIntBase10 (builtins.head secMatch)
      else if hmMatch != null then
        (lib.toIntBase10 (builtins.elemAt hmMatch 0)) * 3600
        + (lib.toIntBase10 (builtins.elemAt hmMatch 1)) * 60
      else
        null;

  # Returns true when any configured ECH block rotates or expires retiring keys
  # faster than once per day, so a more frequent ECH timer is advisable.
  echNeedsFrequentTimer =
    cfg:
    lib.any (
      e:
      let
        everySec = if e.rotate != null then parseDurationSeconds e.rotate.every else null;
        graceSec = if e.rotate != null then parseDurationSeconds e.rotate.gracePeriod else null;
      in
      (everySec != null && everySec < 86400) || (graceSec != null && graceSec < 86400)
    ) (builtins.attrValues (cfg.ech or { }));

  # Returns true when any ECH block has both deploy targets and DNS targets
  # (relevant for two-phase privilege separation where DNS publication runs
  # after deployment completes).
  echHasDeployAndDNS =
    cfg: lib.any (e: e.deploys != { } && e.dns != { }) (builtins.attrValues (cfg.ech or { }));

  # Extract the numeric port from a host:port listen address (e.g. ":80",
  # "0.0.0.0:443", "[::]:80"), or null if non-numeric.
  extractListenPort =
    addr:
    if addr == null then
      null
    else
      let
        m = builtins.match ".*:([0-9]+)" addr;
      in
      if m != null then lib.toIntBase10 (builtins.head m) else null;

  needsPrivilegedBind =
    cfg:
    let
      listens =
        lib.optional (
          cfg.globalChallenge != null && cfg.globalChallenge.listen != null
        ) cfg.globalChallenge.listen
        ++ lib.concatMap (
          g: lib.optional (g.challenge != null && g.challenge.listen != null) g.challenge.listen
        ) (builtins.attrValues (cfg.groups or { }))
        ++ lib.concatMap (
          c: lib.optional (c.challenge != null && c.challenge.listen != null) c.challenge.listen
        ) (builtins.attrValues (cfg.certificates or { }));
    in
    lib.any (
      addr:
      let
        p = extractListenPort addr;
      in
      p != null && p > 0 && p < 1024
    ) listens;

  collectWebroots =
    cfg:
    lib.unique (
      lib.optional (
        cfg.globalChallenge != null && cfg.globalChallenge.webroot != null
      ) cfg.globalChallenge.webroot
      ++ lib.concatMap (
        g: lib.optional (g.challenge != null && g.challenge.webroot != null) g.challenge.webroot
      ) (builtins.attrValues (cfg.groups or { }))
      ++ lib.concatMap (
        c: lib.optional (c.challenge != null && c.challenge.webroot != null) c.challenge.webroot
      ) (builtins.attrValues (cfg.certificates or { }))
    );

  needsNsupdate =
    cfg:
    lib.any (p: (p.driver == "rfc2136" || p.driver == "nsupdate") && p.command == null) (
      builtins.attrValues (cfg.providers or { })
    );

  needsSSH = cfg: (cfg.hosts or { }) != { };
in
{
  inherit
    makeCredentialName
    renderConfig
    evalConfig
    mkValidatedConfigFile
    mkConfigFile
    collectCredentials
    resolvePaths
    parseDurationSeconds
    echNeedsFrequentTimer
    echHasDeployAndDNS
    needsPrivilegedBind
    collectWebroots
    needsNsupdate
    needsSSH
    ;
}
