#!/usr/bin/env bash
# Sign release artifacts with a detached minisign/signify signature.
#
# Usage (recommended for a release):
#   ./scripts/sign-release.sh SHA256SUMS.txt MuseDesk-<version>-live-windows-x64.zip
#
# For each file this creates <file>.sig next to it. Publish the .sig
# files as GitHub release assets alongside the zip and SHA256SUMS.txt.
# The auto-updater (src/update.rs) verifies SHA256SUMS.txt.sig against
# the maintainer public key pinned in the binary
# (PINNED_MINISIGN_PUBKEY_B64) BEFORE trusting the hash inside
# SHA256SUMS.txt, and likewise verifies <zip>.sig if published. Any
# signature failure refuses the update. With no .sig asset at all it
# falls back to SHA-256-only verification and reports a warning.
#
# Both signature flavours are understood by the updater:
#   * minisign default "ED": Ed25519 over BLAKE2b-512(file), with a
#     trusted comment + global signature. (Legacy "Ed" also works.)
#   * signify "Ed": Ed25519 over the file bytes, no trusted comment.
# Do not add minisign's -l/--legacy flag; the default is supported.
#
# One-time key setup (maintainer, offline):
#   * minisign:
#         minisign -G -p musedesk.pub -s musedesk.key
#     then set MINISIGN_KEY=/path/to/musedesk.key when signing.
#   * signify:
#         signify -G -p musedesk.pub -s musedesk.sec
#     then set SIGNIFY_KEY=/path/to/musedesk.sec when signing.
# Pin the public key: copy line 2 of musedesk.pub (the base64
# "RW..." line) into PINNED_MINISIGN_PUBKEY_B64 in src/update.rs and
# ship a build containing it BEFORE publishing signed releases.
# Until then the pinned value is an all-zero placeholder and signed
# updates are refused (fail closed) by design.
#
# Verify a signature locally the same way the updater does:
#   minisign -V -p musedesk.pub -m SHA256SUMS.txt -x SHA256SUMS.txt.sig
#   signify  -V -p musedesk.pub -m SHA256SUMS.txt -x SHA256SUMS.txt.sig
#
# The secret key must NEVER be committed or uploaded as a release
# asset; only musedesk.pub's public line and the .sig files are
# public. If neither tool nor key is available, this script prints a
# warning and exits 0 so unsigned local packaging still works (the
# release is then protected only by the SHA-256 checksums). Set
# REQUIRE_SIGN=1 to make a missing tool/key/file a hard failure,
# e.g. in a real release pipeline.
set -euo pipefail

if [ "$#" -eq 0 ]; then
    echo "Usage: $0 <file> [file...]" >&2
    exit 2
fi

MINISIGN_KEY="${MINISIGN_KEY:-$HOME/.minisign/minisign.key}"
SIGNIFY_KEY="${SIGNIFY_KEY:-$HOME/.signify/musedesk.sec}"
REQUIRE_SIGN="${REQUIRE_SIGN:-0}"

fail_or_warn() {
    echo "WARNING: $1" >&2
    if [ "$REQUIRE_SIGN" = "1" ]; then
        exit 1
    fi
}

sign_one() {
    local file="$1"
    if [ ! -f "$file" ]; then
        fail_or_warn "$file not found; skipping signature"
        return 0
    fi
    if command -v minisign >/dev/null 2>&1 && [ -f "$MINISIGN_KEY" ]; then
        minisign -S -s "$MINISIGN_KEY" -m "$file" -x "$file.sig"
        echo "Signed (minisign): $file.sig"
    elif command -v signify >/dev/null 2>&1 && [ -f "$SIGNIFY_KEY" ]; then
        signify -S -s "$SIGNIFY_KEY" -m "$file" -x "$file.sig"
        echo "Signed (signify): $file.sig"
    else
        fail_or_warn "no signing tool/key available; $file left unsigned."
        echo "         Install minisign (or signify) and set MINISIGN_KEY" >&2
        echo "         (or SIGNIFY_KEY) to produce $file.sig." >&2
    fi
}

for file in "$@"; do
    sign_one "$file"
done
