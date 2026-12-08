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

SITE_DIR="${SITE_DIR:-build/site}"
SITE_SSH_HOST="${SITE_SSH_HOST:-}"
SITE_SSH_PORT="${SITE_SSH_PORT:-22}"
SITE_SSH_USER="${SITE_SSH_USER:-}"
SITE_SSH_KEY="${SITE_SSH_KEY:-}"
SITE_SSH_KNOWN_HOSTS="${SITE_SSH_KNOWN_HOSTS:-}"
SITE_REMOTE_DIR="${SITE_REMOTE_DIR:-/}"

for var in SITE_SSH_HOST SITE_SSH_USER SITE_SSH_KEY SITE_SSH_KNOWN_HOSTS; do
  if [ -z "${!var}" ]; then
    echo "error: ${var} is required" >&2
    exit 1
  fi
done

if [ ! -d "$SITE_DIR" ] || [ ! -f "$SITE_DIR/index.html" ]; then
  echo "error: built site not found in ${SITE_DIR}" >&2
  exit 1
fi

SSH_TMP="$(mktemp -d "${TMPDIR:-/tmp}/gibcert-site-ssh.XXXXXX")"
chmod 700 "$SSH_TMP"
trap 'rm -rf "$SSH_TMP"' EXIT

printf '%s\n' "$SITE_SSH_KEY" > "$SSH_TMP/id_ed25519"
chmod 600 "$SSH_TMP/id_ed25519"

printf '%s\n' "$SITE_SSH_KNOWN_HOSTS" > "$SSH_TMP/known_hosts"
chmod 600 "$SSH_TMP/known_hosts"

SSH_CMD="ssh -i ${SSH_TMP}/id_ed25519 -p ${SITE_SSH_PORT} -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${SSH_TMP}/known_hosts -o BatchMode=yes -o ConnectTimeout=15"

echo "==> Deploying ${SITE_DIR}/ to ${SITE_SSH_USER}@${SITE_SSH_HOST}:${SITE_REMOTE_DIR}"
rsync -rtz --delete --delay-updates \
  --chmod=Du=rwx,Dg=rx,Do=rx,Fu=rw,Fg=r,Fo=r \
  -e "$SSH_CMD" \
  "${SITE_DIR%/}/" \
  "${SITE_SSH_USER}@${SITE_SSH_HOST}:${SITE_REMOTE_DIR}"
echo "==> Site deployed"
