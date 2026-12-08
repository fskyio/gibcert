#!/usr/bin/env bash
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

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GITEA_URL="${GITEA_URL:-https://gitfield.org}"
GITEA_URL="${GITEA_URL%/}"
GITEA_REPO="${GITEA_REPO:-fsky/gibcert}"
GITEA_TOKEN="${GITEA_TOKEN:-}"
TAG="${TAG:-}"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist}"

if [ -z "$GITEA_TOKEN" ]; then
  echo "error: GITEA_TOKEN is required" >&2
  exit 1
fi
if [ -z "$TAG" ]; then
  echo "error: TAG is required (e.g. v0.3.1)" >&2
  exit 1
fi
if [ ! -d "$DIST_DIR" ]; then
  echo "error: DIST_DIR does not exist: $DIST_DIR" >&2
  exit 1
fi

VERSION="${TAG#v}"
RELEASE_NAME="gibcert ${TAG}"
PRERELEASE="false"
if [[ "$TAG" == *-* ]]; then
  PRERELEASE="true"
fi

API_BASE="${GITEA_URL}/api/v1/repos/${GITEA_REPO}"

# Extract matching release notes and compare link from CHANGELOG.md (mirrors site/releases.go).
RELEASE_BODY="$(python3 - "$ROOT_DIR/CHANGELOG.md" "$VERSION" <<'PY'
import re, sys

path, version = sys.argv[1], sys.argv[2].lstrip("v")
try:
    text = open(path, encoding="utf-8").read()
except FileNotFoundError:
    sys.exit(0)

heading_re = re.compile(r'^##\s+\[?v?([^\]\s]+)\]?')
ref_re = re.compile(r'^\[([^\]]+)\]:\s+(\S+)')

out = []
compare_url = ""
in_section = False
for line in text.splitlines():
    m_ref = ref_re.match(line)
    if m_ref:
        ref_ver = m_ref.group(1).strip().lstrip("v")
        if ref_ver == version and "/compare/" in m_ref.group(2):
            compare_url = m_ref.group(2).strip()
        continue
    if line.startswith("## "):
        if in_section:
            in_section = False
            continue
        m = heading_re.match(line)
        if m and m.group(1).lstrip("v") == version:
            in_section = True
        continue
    if in_section:
        out.append(line)

body = "\n".join(out).strip()
if body and compare_url:
    body = f"{body}\n\n**Full Changelog**: {compare_url}"
print(body)
PY
)"
if [ -z "$RELEASE_BODY" ]; then
  echo "warning: no CHANGELOG.md section found for version ${VERSION}; publishing empty release notes" >&2
fi

PAYLOAD="$(python3 - "$TAG" "$RELEASE_NAME" "$RELEASE_BODY" "$PRERELEASE" <<'PY'
import json, sys

tag, name, body, pre = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "true"
print(json.dumps({
    "tag_name": tag,
    "name": name,
    "body": body,
    "draft": False,
    "prerelease": pre,
}))
PY
)"

TMP_RESP="$(mktemp)"
trap 'rm -f "$TMP_RESP"' EXIT

HTTP_CODE="$(curl -sS -o "$TMP_RESP" -w '%{http_code}' \
  -H "Authorization: token ${GITEA_TOKEN}" \
  "${API_BASE}/releases/tags/${TAG}")"

if [ "$HTTP_CODE" = "200" ]; then
  RELEASE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$TMP_RESP")"
  echo "==> Updating existing Gitea release ${TAG} (id=${RELEASE_ID})"
  PATCH_CODE="$(curl -sS -o "$TMP_RESP" -w '%{http_code}' \
    -X PATCH \
    -H "Authorization: token ${GITEA_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$PAYLOAD" \
    "${API_BASE}/releases/${RELEASE_ID}")"
  if [ "$PATCH_CODE" != "200" ]; then
    echo "error: PATCH release failed with HTTP ${PATCH_CODE}" >&2
    cat "$TMP_RESP" >&2
    exit 1
  fi
elif [ "$HTTP_CODE" = "404" ]; then
  echo "==> Creating Gitea release ${TAG} (prerelease=${PRERELEASE})"
  POST_CODE="$(curl -sS -o "$TMP_RESP" -w '%{http_code}' \
    -X POST \
    -H "Authorization: token ${GITEA_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$PAYLOAD" \
    "${API_BASE}/releases")"
  if [ "$POST_CODE" != "201" ]; then
    echo "error: POST release failed with HTTP ${POST_CODE}" >&2
    cat "$TMP_RESP" >&2
    exit 1
  fi
  RELEASE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$TMP_RESP")"
else
  echo "error: lookup release ${TAG} failed with HTTP ${HTTP_CODE}" >&2
  cat "$TMP_RESP" >&2
  exit 1
fi

# Fetch existing assets so re-runs replace same-named assets cleanly.
ASSETS_CODE="$(curl -sS -o "$TMP_RESP" -w '%{http_code}' \
  -H "Authorization: token ${GITEA_TOKEN}" \
  "${API_BASE}/releases/${RELEASE_ID}/assets")"
if [ "$ASSETS_CODE" != "200" ]; then
  echo "error: list release assets failed with HTTP ${ASSETS_CODE}" >&2
  cat "$TMP_RESP" >&2
  exit 1
fi

EXISTING_ASSETS="$(python3 - "$TMP_RESP" <<'PY'
import json, sys
for a in json.load(open(sys.argv[1])):
    print(f"{a['id']}\t{a['name']}")
PY
)"

shopt -s nullglob
FILES=("$DIST_DIR"/*)
if [ "${#FILES[@]}" -eq 0 ]; then
  echo "error: no artifacts found in $DIST_DIR" >&2
  exit 1
fi

for filepath in "${FILES[@]}"; do
  [ -f "$filepath" ] || continue
  filename="$(basename "$filepath")"

  if [ -n "$EXISTING_ASSETS" ]; then
    old_id="$(awk -F'\t' -v name="$filename" '$2 == name { print $1 }' <<< "$EXISTING_ASSETS")"
    if [ -n "$old_id" ]; then
      echo "    -> Replacing existing asset ${filename} (id=${old_id})"
      DEL_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
        -X DELETE \
        -H "Authorization: token ${GITEA_TOKEN}" \
        "${API_BASE}/releases/${RELEASE_ID}/assets/${old_id}")"
      if [ "$DEL_CODE" != "204" ]; then
        echo "error: delete asset ${filename} failed with HTTP ${DEL_CODE}" >&2
        exit 1
      fi
    fi
  fi

  echo "    -> Uploading ${filename}"
  UP_CODE="$(curl -sS -o "$TMP_RESP" -w '%{http_code}' \
    -X POST \
    -H "Authorization: token ${GITEA_TOKEN}" \
    -F "attachment=@${filepath}" \
    "${API_BASE}/releases/${RELEASE_ID}/assets?name=${filename}")"
  if [ "$UP_CODE" != "201" ]; then
    echo "error: upload ${filename} failed with HTTP ${UP_CODE}" >&2
    cat "$TMP_RESP" >&2
    exit 1
  fi
done

echo "==> Published ${TAG} to ${GITEA_URL}/${GITEA_REPO}/releases/tag/${TAG}"
