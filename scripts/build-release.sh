#!/bin/sh
# Builds every release artifact into ./dist: static server binaries (Linux, macOS, Windows; amd64 and arm64),
# the Helm chart package and SHA256SUMS. CI runs exactly this script, so a release can be rehearsed locally:
#   sh scripts/build-release.sh v0.2
set -eu
VERSION="${1:?usage: build-release.sh <version, e.g. v0.2>}"
OUT="${OUT:-dist}"
rm -rf "$OUT" && mkdir -p "$OUT/stage"
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os="${t%/*}"; arch="${t#*/}"
  name="paste_${VERSION}_${os}_${arch}"
  dir="$OUT/stage/$name"; mkdir -p "$dir"
  ext=""; [ "$os" = windows ] && ext=".exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.Version=${VERSION}" -o "$dir/paste${ext}" ./cmd/paste
  cp LICENSE-APACHE LICENSE-MIT README.md SECURITY.md "$dir/"
  if [ "$os" = windows ]; then
    (cd "$OUT/stage" && zip -qr "../${name}.zip" "$name")
  else
    tar -C "$OUT/stage" -czf "$OUT/${name}.tar.gz" "$name"
  fi
  echo "built $name"
done
rm -rf "$OUT/stage"
if command -v helm >/dev/null 2>&1; then
  helm package deploy/helm/paste --version "${VERSION#v}" --app-version "${VERSION#v}" -d "$OUT" >/dev/null
  echo "packaged chart"
else
  echo "helm not found: chart not packaged" >&2
fi
(cd "$OUT" && sha256sum * > SHA256SUMS)
ls -l "$OUT"
