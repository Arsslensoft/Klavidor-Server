#!/usr/bin/env bash
# Unpacks the web vault the `web-dist` job built, once it is the file that job made, and puts the
# release's signature beside it once it is the one `web-sign` made (release.yml,
# docs/web-integrity.md). Artifacts carry the files from job to job; the SHA-256 values come from
# those jobs' outputs.
#
#   WEB_DIST_SHA256=... [SIGNATURE_SHA256=...] .github/scripts/unpack-web.sh <downloads> <web dist>
#
# SIGNATURE_SHA256 is empty when the release is not signed: no signature is taken then.
set -euo pipefail

from="$1"
to="$2"

check() {
  local got
  # The macOS runners have shasum, and not every one has sha256sum
  if command -v sha256sum >/dev/null; then
    got="$(sha256sum < "$1")"
  else
    got="$(shasum -a 256 < "$1")"
  fi
  if [ "${got%% *}" != "$2" ]; then
    echo "::error::${1##*/} is not the file this run made" >&2
    exit 1
  fi
}

check "$from/web-dist.tar" "${WEB_DIST_SHA256:?the web-dist job gave no SHA-256}"
mkdir -p "$to"
# From stdin: tar reads a Windows drive letter in a file's name as another machine
tar -xf - -C "$to" < "$from/web-dist.tar"
if [ -n "${SIGNATURE_SHA256:-}" ]; then
  check "$from/web-manifest.sig.json" "$SIGNATURE_SHA256"
  cp "$from/web-manifest.sig.json" "$to/"
fi
