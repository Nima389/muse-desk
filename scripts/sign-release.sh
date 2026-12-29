#!/usr/bin/env bash
# Sign release artifacts with a detached minisign/signify signature.
#
# Usage:
#   ./scripts/sign-release.sh <file> [file...]
#
# For each file this creates <file>.sig next to it. The .sig files are
# meant to be published alongside the zip and SHA256SUMS.txt in the
# GitHub release, and committed if desired (they are not gitignored).
# The auto-updater can verify SHA256SUMS.txt.sig against the public key
# pinned in the agent, then verify the zip hash against SHA256SUMS.txt.
#
# Key handling:
#   * minisign: set MINISIGN_KEY to the secret key file
#     (default: ~/.minisign/minisign.key). Generate once with:
#         minisign -G
#     Publish the public key (minisign.pub) in the repo / release notes.
#   * signify: set SIGNIFY_KEY to the secret key file
#     (e.g. ~/.signify/musedesk.sec). Generate once with:
#         signify -G -p musedesk.pub -s musedesk.sec
#
# The secret key must NEVER be committed (see .gitignore) or uploaded.
# If neither tool nor key is available, this script prints a warning
# and exits 0 so unsigned local packaging still works; the release is
# then protected only by the SHA-256 checksums.
set -euo pipefail

if [ "$#" -eq 0 ]; then
    echo "Usage: $0 <file> [file...]" >&2
    exit 2
fi

MINISIGN_KEY="${MINISIGN_KEY:-$HOME/.minisign/minisign.key}"
SIGNIFY_KEY="${SIGNIFY_KEY:-$HOME/.signify/musedesk.sec}"

sign_one() {
    local file="$1"
    if [ ! -f "$file" ]; then
        echo "WARNING: $file not found; skipping signature" >&2
        return 0
    fi
    if command -v minisign >/dev/null 2>&1 && [ -f "$MINISIGN_KEY" ]; then
        minisign -S -s "$MINISIGN_KEY" -m "$file" -x "$file.sig"
        echo "Signed (minisign): $file.sig"
    elif command -v signify >/dev/null 2>&1 && [ -f "$SIGNIFY_KEY" ]; then
        signify -S -s "$SIGNIFY_KEY" -m "$file" -x "$file.sig"
        echo "Signed (signify): $file.sig"
    else
        echo "WARNING: no signing tool/key available; $file left unsigned." >&2
        echo "         Install minisign (or signify) and set MINISIGN_KEY" >&2
        echo "         (or SIGNIFY_KEY) to produce $file.sig." >&2
    fi
}

for file in "$@"; do
    sign_one "$file"
done
