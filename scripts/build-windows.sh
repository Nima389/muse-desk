#!/usr/bin/env bash
# Cross-compile 2BDesk.exe for Windows x64 from Linux.
# Uses the x86_64-pc-windows-gnullvm target with clang+lld.
# NOTE: x86_64-pc-windows-gnu linked with this environment's mingw-w64 gcc
# produced binaries that crashed with 0xC0000005 before main() on real
# Windows (verified 2026-12-28 on a Windows Server 2022 VPS, including a
# minimal hello-world). gnullvm binaries run correctly there.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
rustup target add x86_64-pc-windows-gnullvm >/dev/null 2>&1 || true
# rustc expects a linker named x86_64-w64-mingw32-clang for gnullvm;
# provide a small wrapper around the system clang+lld.
WRAP_DIR="$(mktemp -d)"
cat > "$WRAP_DIR/x86_64-w64-mingw32-clang" <<'EOF'
#!/bin/sh
exec clang --target=x86_64-pc-windows-gnu -fuse-ld=lld "$@"
EOF
chmod +x "$WRAP_DIR/x86_64-w64-mingw32-clang"
export PATH="$WRAP_DIR:$PATH"
cargo build --release --target x86_64-pc-windows-gnullvm
ls -la target/x86_64-pc-windows-gnullvm/release/2BDesk.exe
sha256sum target/x86_64-pc-windows-gnullvm/release/2BDesk.exe
