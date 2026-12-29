#!/usr/bin/env bash
# Cross-compile MuseDesk.exe for Windows x64 from Linux.
# Uses the x86_64-pc-windows-gnullvm target with clang+lld.
# NOTE: x86_64-pc-windows-gnu linked with this environment's mingw-w64 gcc
# produced binaries that crashed with 0xC0000005 before main() on real
# Windows (verified 2026-12-28 on a Windows Server 2022 VPS, including a
# minimal hello-world). gnullvm binaries run correctly there.
#
# The exe icon + VERSIONINFO metadata are embedded by build.rs, which
# finds llvm-windres/windres/llvm-rc (including versioned names such as
# llvm-windres-23) on PATH. Set MUSE_RC to override the resource compiler.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
rustup target add x86_64-pc-windows-gnullvm >/dev/null 2>&1 || true
# The gnullvm link needs the mingw-w64 import libraries (libkernel32.a
# and friends); clang/lld alone are not enough.
if [ ! -e /usr/x86_64-w64-mingw32/lib/libkernel32.a ] &&
   ! find /usr/lib/llvm*/x86_64-w64-mingw32 -name libkernel32.a 2>/dev/null | grep -q .; then
    echo "ERROR: mingw-w64 import libraries not found." >&2
    echo "       On Debian/Ubuntu: sudo apt install mingw-w64" >&2
    exit 1
fi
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
EXE="target/x86_64-pc-windows-gnullvm/release/MuseDesk.exe"
ls -la "$EXE"
sha256sum "$EXE"
# Sanity check: the embedded icon/VERSIONINFO live in a .rsrc section.
if command -v llvm-objdump >/dev/null 2>&1; then
    OBJDUMP=llvm-objdump
else
    OBJDUMP="$(ls /usr/bin/llvm-objdump-* 2>/dev/null | sort -V | tail -1 || true)"
fi
if [ -n "${OBJDUMP:-}" ]; then
    if "$OBJDUMP" -h "$EXE" | grep -q '\.rsrc'; then
        echo "OK: .rsrc section present (icon + VERSIONINFO embedded)"
    else
        echo "WARNING: no .rsrc section - icon/VERSIONINFO were NOT embedded" >&2
        echo "         Install llvm-windres or set MUSE_RC and rebuild." >&2
    fi
fi
