"""Regenerate app icons from assets/*.svg.  Needs: rsvg-convert (librsvg), ImageMagick `convert`, Pillow.

Writes electron/build/icon.{png,ico,icns} (used by electron-builder) and frontend/icon.svg (favicon + UI logo).
The generated files are committed, so you only need to run this if you change the artwork.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

root = Path(__file__).resolve().parents[1]
big, small = root / "assets" / "icon.svg", root / "assets" / "icon-small.svg"
out = root / "electron" / "build"
out.mkdir(parents=True, exist_ok=True)


def render(svg: Path, size: int, dest: Path) -> Path:
    subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), "-o", str(dest), str(svg)], check=True)
    return dest


with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    render(big, 1024, out / "icon.png")

    # Windows .ico: the bolder artwork for tiny sizes, the detailed artwork from 48px up
    ico_parts = []
    for s in (16, 24, 32, 48, 64, 128, 256):
        ico_parts.append(render(small if s <= 32 else big, s, tmp / f"{s}.png"))
    subprocess.run(["convert", *map(str, ico_parts), str(out / "icon.ico")], check=True)

    # macOS .icns
    sizes = [16, 32, 64, 128, 256, 512, 1024]
    imgs = [Image.open(render(small if s <= 32 else big, s, tmp / f"m{s}.png")).convert("RGBA") for s in sizes]
    imgs[-1].save(out / "icon.icns", format="ICNS", append_images=imgs[:-1])

shutil.copy(big, root / "frontend" / "icon.svg")
print("icons written to", out)
