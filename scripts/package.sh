#!/usr/bin/env bash
# Build the Live portable zip: MuseDesk-<version>-live-windows-x64.zip
#
# Output directory: override with OUT_DIR; the default is the
# historical delivery folder ~/workspace/goals/2b-pc/files/ when it
# exists, otherwise ./dist/. The GitHub release workflow sets OUT_DIR.
#
# The zip contains MuseDesk.exe, MuseDeskPanel.exe (when built), the
# installer/uninstaller, install READMEs, docs, relay, client, and a
# SHA256SUMS.txt covering both executables.
# Next to the zip we write SHA256SUMS.txt (and a SHA256SUMS copy) with
# the zip's own hash - the auto-updater verifies downloads against it.
# Set SIGN=1 to also produce detached minisign/signify signatures
# (see scripts/sign-release.sh).
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
if [ -z "$VERSION" ]; then
    echo "Could not read version from Cargo.toml" >&2
    exit 1
fi
ZIP_NAME="MuseDesk-${VERSION}-live-windows-x64.zip"

./scripts/build-windows.sh

STAGE="$(mktemp -d)/MuseDesk"
mkdir -p "$STAGE/docs" "$STAGE/relay" "$STAGE/client"
cp target/x86_64-pc-windows-gnullvm/release/MuseDesk.exe "$STAGE/"
# Tauri panel app: included when built (Windows/CI). PANEL_EXE can
# point at a MuseDeskPanel.exe built elsewhere.
PANEL_EXE="${PANEL_EXE:-tauri/src-tauri/target/release/MuseDeskPanel.exe}"
if [ -f "$PANEL_EXE" ]; then
    cp "$PANEL_EXE" "$STAGE/MuseDeskPanel.exe"
    echo "Included Tauri panel app: $PANEL_EXE"
else
    echo "NOTE: MuseDeskPanel.exe not built; package will fall back to browser panel." >&2
fi
cp packaging/install.ps1 packaging/uninstall.ps1 packaging/Install.cmd \
   packaging/README-INSTALL.txt packaging/README-INSTALL.fa.txt \
   packaging/README-LIVE.txt "$STAGE/"
cp README.md README.fa.md CHANGELOG.md LICENSE "$STAGE/"
cp docs/*.fa.md "$STAGE/docs/"
cp relay/relay.mjs relay/package.json relay/README.md "$STAGE/relay/"
# Client file name is owned by the client; ship whatever .mjs it provides.
cp client/*.mjs "$STAGE/client/"
# Checksums of BOTH executables, verifiable after extraction with:
#   sha256sum -c SHA256SUMS.txt        (inside the extracted MuseDesk folder)
# MuseDeskPanel.exe is listed whenever it is in the package; if it was
# not built (see the NOTE above) the sums cover MuseDesk.exe only and
# we say so loudly instead of silently shipping a partial list.
if [ -f "$STAGE/MuseDeskPanel.exe" ]; then
    (cd "$STAGE" && sha256sum MuseDesk.exe MuseDeskPanel.exe > SHA256SUMS.txt)
else
    echo "WARNING: MuseDeskPanel.exe missing; in-zip SHA256SUMS.txt covers MuseDesk.exe only." >&2
    (cd "$STAGE" && sha256sum MuseDesk.exe > SHA256SUMS.txt)
fi
cp "$STAGE/SHA256SUMS.txt" "$STAGE/SHA256SUMS"

if [ -n "${OUT_DIR:-}" ]; then
    OUT="$OUT_DIR"
elif [ -d "$HOME/workspace/goals/2b-pc/files" ]; then
    OUT="$HOME/workspace/goals/2b-pc/files"
else
    OUT="$PWD/dist"
fi
mkdir -p "$OUT"
rm -f "$OUT/$ZIP_NAME"
(cd "$(dirname "$STAGE")" && zip -r -q -X "$OUT/$ZIP_NAME" MuseDesk)
# External checksum: standard sha256sum format for the zip itself,
# verifiable from the output directory with:  sha256sum -c SHA256SUMS.txt
(cd "$OUT" && sha256sum "$ZIP_NAME" > SHA256SUMS.txt && cp SHA256SUMS.txt SHA256SUMS)
cat "$OUT/SHA256SUMS.txt"
cat "$STAGE/SHA256SUMS.txt"
unzip -l "$OUT/$ZIP_NAME"

if [ "${SIGN:-0}" = "1" ]; then
    ./scripts/sign-release.sh "$OUT/$ZIP_NAME" "$OUT/SHA256SUMS.txt"
fi
echo "Release zip: $OUT/$ZIP_NAME"
