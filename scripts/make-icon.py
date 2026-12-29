#!/usr/bin/env python3
"""Convert assets/icon.png to a multi-size assets/icon.ico.

The .ico is embedded into MuseDesk.exe by build.rs (and reused by the
Tauri app). Run this after changing icon.png:

    python3 scripts/make-icon.py

Requires Pillow (pip install Pillow).
"""
import pathlib
import sys

try:
    from PIL import Image
except ImportError:
    sys.exit("Pillow is required: pip install Pillow")

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "assets" / "icon.png"
DST = ROOT / "assets" / "icon.ico"
SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def main() -> None:
    image = Image.open(SRC).convert("RGBA")
    image.save(DST, format="ICO", sizes=SIZES)
    print(f"Wrote {DST} with sizes {[s[0] for s in SIZES]}")


if __name__ == "__main__":
    main()
