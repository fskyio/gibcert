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

GO="${GO:-go}"
NFPM_VERSION="${NFPM_VERSION:-v2.49.0}"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist}"
BUILT_BY="${BUILT_BY:-release-build}"

RAW_VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)}"
VERSION="${RAW_VERSION#v}"
COMMIT="${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)}"
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  DATE="${DATE:-$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)}"
else
  DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
fi

MODULE="$("$GO" list -m)"
LDFLAGS="-s -w -X ${MODULE}/internal/buildinfo.Version=${VERSION} -X ${MODULE}/internal/buildinfo.Commit=${COMMIT} -X ${MODULE}/internal/buildinfo.Date=${DATE} -X ${MODULE}/internal/buildinfo.BuiltBy=${BUILT_BY}"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gibcert-release.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR" "$STAGE_DIR/completions" "$STAGE_DIR/man" "$STAGE_DIR/bin"

echo "==> Building host gibcert to generate shell completions"
"$GO" build -trimpath -o "$STAGE_DIR/host-gibcert" ./cmd/gibcert
"$STAGE_DIR/host-gibcert" completion bash > "$STAGE_DIR/completions/gibcert.bash"
"$STAGE_DIR/host-gibcert" completion zsh  > "$STAGE_DIR/completions/_gibcert"
"$STAGE_DIR/host-gibcert" completion fish > "$STAGE_DIR/completions/gibcert.fish"

echo "==> Compressing manpages"
gzip -9nc docs/man/gibcert.1 > "$STAGE_DIR/man/gibcert.1.gz"
gzip -9nc docs/man/gibcert-receive.1 > "$STAGE_DIR/man/gibcert-receive.1.gz"
gzip -9nc docs/man/gibcert.scfg.5 > "$STAGE_DIR/man/gibcert.scfg.5.gz"
printf 'gibcert: statically-linked-binary\n' > "$STAGE_DIR/lintian-overrides"

TAR_EXTRA=()
if tar --version 2>/dev/null | grep -qi "GNU tar"; then
  TAR_EXTRA=(--sort=name --owner=0 --group=0 --numeric-owner)
  if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    TAR_EXTRA+=(--mtime="@${SOURCE_DATE_EPOCH}")
  fi
fi

TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/amd64"
  "darwin/arm64"
  "freebsd/amd64"
  "freebsd/arm64"
  "openbsd/amd64"
  "openbsd/arm64"
  "netbsd/amd64"
  "netbsd/arm64"
  "windows/amd64"
  "windows/arm64"
  "dragonfly/amd64"
  "illumos/amd64"
  "solaris/amd64"
  "plan9/amd64"
)

for target in "${TARGETS[@]}"; do
  goos="${target%/*}"
  goarch="${target#*/}"
  ext=""
  if [ "$goos" = "windows" ]; then
    ext=".exe"
  fi

  bin_out="$STAGE_DIR/bin/${goos}_${goarch}"
  pkg_root="$STAGE_DIR/archive/${goos}_${goarch}"
  mkdir -p "$bin_out" \
    "$pkg_root/etc" \
    "$pkg_root/contrib/examples" \
    "$pkg_root/contrib/systemd" \
    "$pkg_root/contrib/completions" \
    "$pkg_root/share/man/man1" \
    "$pkg_root/share/man/man5"

  echo "==> Compiling ${goos}/${goarch}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    "$GO" build -trimpath -ldflags "$LDFLAGS" -o "$bin_out/gibcert${ext}" ./cmd/gibcert
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    "$GO" build -trimpath -ldflags "$LDFLAGS" -o "$bin_out/gibcert-receive${ext}" ./cmd/gibcert-receive

  cp "$bin_out/gibcert${ext}" "$bin_out/gibcert-receive${ext}" "$pkg_root/"
  cp LICENSE NOTICE README.md "$pkg_root/"
  cp etc/gibcert.scfg "$pkg_root/etc/"
  cp contrib/examples/*.scfg "$pkg_root/contrib/examples/"
  cp contrib/systemd/gibcert.service contrib/systemd/gibcert.timer "$pkg_root/contrib/systemd/"
  cp "$STAGE_DIR/completions/"* "$pkg_root/contrib/completions/"
  cp docs/man/gibcert.1 docs/man/gibcert-receive.1 "$pkg_root/share/man/man1/"
  cp docs/man/gibcert.scfg.5 "$pkg_root/share/man/man5/"

  archive="${DIST_DIR}/gibcert-${VERSION}-${goos}-${goarch}.tar.gz"
  tar "${TAR_EXTRA[@]}" -C "$pkg_root" -czf "$archive" .
done

echo "==> Building Linux packages (deb, rpm, apk) with nfpm ${NFPM_VERSION}"
NFPM_CMD="${NFPM:-}"
for arch in amd64 arm64; do
  bin_dir="$STAGE_DIR/bin/linux_${arch}"
  nfpm_cfg="$STAGE_DIR/nfpm-${arch}.yaml"
  sed \
    -e "s|\${VERSION}|${VERSION}|g" \
    -e "s|\${ARCH}|${arch}|g" \
    -e "s|\${BIN_DIR}|${bin_dir}|g" \
    -e "s|\${STAGE_DIR}|${STAGE_DIR}|g" \
    packaging/nfpm.yaml > "$nfpm_cfg"

  for fmt in deb rpm apk; do
    out="${DIST_DIR}/gibcert_${VERSION}_linux_${arch}.${fmt}"
    echo "    -> $(basename "$out")"
    if [ -n "$NFPM_CMD" ]; then
      "$NFPM_CMD" package --config "$nfpm_cfg" --packager "$fmt" --target "$out"
    else
      "$GO" run "github.com/goreleaser/nfpm/v2/cmd/nfpm@${NFPM_VERSION}" \
        package --config "$nfpm_cfg" --packager "$fmt" --target "$out"
    fi
  done
done

echo "==> Generating checksums.txt"
(
  cd "$DIST_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C sha256sum *.tar.gz *.deb *.rpm *.apk > checksums.txt
  else
    LC_ALL=C shasum -a 256 *.tar.gz *.deb *.rpm *.apk > checksums.txt
  fi
)

echo "==> Release artifacts written to ${DIST_DIR}:"
ls -lh "$DIST_DIR"
