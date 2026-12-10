#!/usr/bin/env bash
# Mirror Hiding Face to multiple independent Git remotes and produce a
# verifiable offline git bundle + SHA256SUMS for decentralized distribution.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT/dist-mirror}"
mkdir -p "$OUT_DIR"

cd "$ROOT"
HEAD_SHA="$(git rev-parse HEAD)"
SHORT_SHA="$(git rev-parse --short HEAD)"
BUNDLE="$OUT_DIR/hiding-face-${SHORT_SHA}.bundle"

git bundle create "$BUNDLE" --all
(cd "$OUT_DIR" && sha256sum "$(basename "$BUNDLE")" > SHA256SUMS)

echo "Created offline git bundle: $BUNDLE (HEAD=$HEAD_SHA)"
echo "Checksums written to: $OUT_DIR/SHA256SUMS"

if [[ "${#}" -gt 1 ]]; then
  shift
  for remote_url in "$@"; do
    echo "Pushing mirror to: $remote_url"
    git push --mirror "$remote_url"
  done
fi
