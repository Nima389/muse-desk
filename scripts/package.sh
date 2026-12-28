#!/usr/bin/env bash
# Build the delivery zip into ~/workspace/goals/2b-pc/files/
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/build-windows.sh
STAGE="$(mktemp -d)/MuseDesk"
mkdir -p "$STAGE/docs" "$STAGE/relay" "$STAGE/client"
cp target/x86_64-pc-windows-gnullvm/release/2BDesk.exe "$STAGE/"
cp packaging/install.ps1 packaging/uninstall.ps1 packaging/README-INSTALL.txt packaging/README-INSTALL.fa.txt "$STAGE/"
cp README.fa.md LICENSE "$STAGE/"
cp docs/*.fa.md "$STAGE/docs/"
cp relay/relay.mjs relay/package.json relay/README.md "$STAGE/relay/"
cp client/2bdesk-client.mjs "$STAGE/client/"
# Checksum of the exe, verifiable after extraction with:
#   sha256sum -c SHA256SUMS.txt        (inside the extracted MuseDesk folder)
(cd "$STAGE" && sha256sum 2BDesk.exe > SHA256SUMS.txt)
OUT="$HOME/workspace/goals/2b-pc/files"
mkdir -p "$OUT"
rm -f "$OUT/MuseDesk-0.1.0-windows-x64.zip"
(cd "$(dirname "$STAGE")" && zip -r -q -X "$OUT/MuseDesk-0.1.0-windows-x64.zip" MuseDesk)
# External checksum file: standard sha256sum format for the zip itself,
# verifiable from the files directory with:  sha256sum -c SHA256SUMS.txt
# The exe hash is recorded inside the zip (MuseDesk/SHA256SUMS.txt) and in
# the morning report, so this file stays machine-checkable as-is.
(cd "$OUT" && sha256sum MuseDesk-0.1.0-windows-x64.zip > SHA256SUMS.txt)
cat "$OUT/SHA256SUMS.txt"
cat "$STAGE/SHA256SUMS.txt"
unzip -l "$OUT/MuseDesk-0.1.0-windows-x64.zip"
