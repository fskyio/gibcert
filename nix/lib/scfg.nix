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

# Pure SCFG AST helpers and serializer.
#
# This module has no NixOS or systemd dependencies and mirrors the quoting
# rules of codeberg.org/emersion/go-scfg and internal/importer/configgen.go.
# It is intended to remain small and easy to mirror in Guile Scheme for Guix.
{ lib }:

let
  # Quote a single SCFG atom. Simple unambiguous tokens stay unquoted; empty
  # strings and tokens with whitespace, quotes, backslashes, braces, '#', or
  # other punctuation are double-quoted with '\\' and '\"' escaped.
  quoteAtom =
    value:
    let
      s =
        if
          builtins.isString value || builtins.isInt value || builtins.isPath value || lib.isDerivation value
        then
          toString value
        else
          throw "gibcert scfg: unsupported parameter type (${builtins.typeOf value})";
      _ =
        if lib.hasInfix "\n" s || lib.hasInfix "\r" s then
          throw "gibcert scfg: parameter cannot contain newline: ${builtins.toJSON s}"
        else
          null;
      safeUnquoted = builtins.stringLength s > 0 && builtins.match "[A-Za-z0-9_.*:/@%+=-]+" s != null;
      escaped = lib.replaceStrings [ "\\" ''"'' ] [ "\\\\" ''\"'' ] s;
    in
    builtins.seq _ (if safeUnquoted then s else ''"${escaped}"'');

  directive = name: params: {
    inherit name params;
    children = [ ];
  };

  block = name: params: children: {
    inherit name params children;
  };

  comment = text: {
    comment = text;
  };

  raw = text: {
    raw = text;
  };

  isBlockLike = d: (d ? raw) || ((d.children or [ ]) != [ ]);

  renderDirective =
    indent: d:
    if d ? comment then
      lib.concatMapStringsSep "\n" (line: if line == "" then "${indent}#" else "${indent}# ${line}") (
        lib.splitString "\n" d.comment
      )
    else if d ? raw then
      lib.removeSuffix "\n" d.raw
    else
      let
        name = quoteAtom d.name;
        params = map quoteAtom (d.params or [ ]);
        head = lib.concatStringsSep " " ([ name ] ++ params);
        children = d.children or [ ];
      in
      if children == [ ] then
        "${indent}${head}"
      else
        let
          body = lib.concatStringsSep "\n" (map (renderDirective "${indent}  ") children);
        in
        "${indent}${head} {\n${body}\n${indent}}";

  # Render a list of top-level SCFG directives into a complete config string.
  # Block-level directives are separated by blank lines while consecutive
  # single-line directives stay grouped.
  toSCFG =
    directives:
    let
      step =
        acc: d:
        let
          rendered = renderDirective "" d;
          blockNow = isBlockLike d;
          sep =
            if acc.text == "" then
              ""
            else if acc.prevBlock || blockNow then
              "\n\n"
            else
              "\n";
        in
        {
          text = acc.text + sep + rendered;
          prevBlock = blockNow;
        };
      res = builtins.foldl' step {
        text = "";
        prevBlock = false;
      } directives;
    in
    if res.text == "" then "" else res.text + "\n";
in
{
  inherit
    quoteAtom
    directive
    block
    comment
    raw
    renderDirective
    toSCFG
    ;
}
