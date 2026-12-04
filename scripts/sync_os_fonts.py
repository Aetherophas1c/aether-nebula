#!/usr/bin/env python3
"""Optional local helper to populate ``bin/fonts/{windows,macos,linux}/`` with
real stock OS font files copied from the local machine (for private/local use).

Aether Nebula ships open-source metric-compatible fonts out of the box (Selawik,
Carlito, Caladea, Gelasio, Liberation, DejaVu, Ubuntu, Noto CJK & Color Emoji)
so all three emulated OS profiles render cleanly with zero garbled text or tofu
boxes. Running this script on a real Windows or macOS machine lets you drop the
host OS's stock fonts into ``bin/fonts/<os>/`` where Chromium automatically
prefers them over the open-source metric-compatible fallbacks without modifying
any system font directories.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import sys

WINDOWS_STOCK_FILES: tuple[str, ...] = (
    "arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf", "ariblk.ttf",
    "bahnschrift.ttf",
    "calibri.ttf", "calibrib.ttf", "calibrii.ttf", "calibriz.ttf", "calibril.ttf",
    "cambria.ttc", "cambriab.ttf", "cambriai.ttf", "cambriaz.ttf",
    "candara.ttf", "candarab.ttf", "candarai.ttf", "candaraz.ttf",
    "comic.ttf", "comicbd.ttf",
    "consola.ttf", "consolab.ttf", "consolai.ttf", "consolaz.ttf",
    "constan.ttf", "constanb.ttf", "corbel.ttf", "corbelb.ttf",
    "cour.ttf", "courbd.ttf", "couri.ttf", "courbi.ttf",
    "framd.ttf", "georgia.ttf", "georgiab.ttf", "georgiai.ttf", "georgiaz.ttf",
    "impact.ttf", "lucon.ttf", "l_10646.ttf",
    "malgun.ttf", "malgunbd.ttf", "marlett.ttf", "micross.ttf",
    "msjh.ttc", "msyh.ttc", "msyhbd.ttc", "msgothic.ttc",
    "nirmala.ttf", "pala.ttf", "palab.ttf",
    "segoepr.ttf", "segoesc.ttf", "segoeui.ttf", "segoeuib.ttf", "segoeuii.ttf",
    "segoeuil.ttf", "seguisb.ttf", "segoeuiz.ttf", "seguibl.ttf",
    "seguiemj.ttf", "seguisym.ttf", "seguihis.ttf", "SegUIVar.ttf",
    "simsun.ttc", "tahoma.ttf", "tahomabd.ttf",
    "times.ttf", "timesbd.ttf", "timesi.ttf", "timesbi.ttf",
    "trebuc.ttf", "trebucbd.ttf", "verdana.ttf", "verdanab.ttf",
    "webdings.ttf", "wingding.ttf", "symbol.ttf", "YuGothR.ttc", "YuGothM.ttc",
)

MACOS_STOCK_FILES: tuple[str, ...] = (
    "Helvetica.ttc", "HelveticaNeue.ttc", "SFNS.ttf", "SFNSMono.ttf",
    "Times.ttc", "Courier.ttc", "Menlo.ttc", "Monaco.ttf",
    "LucidaGrande.ttc", "Avenir.ttc", "Avenir Next.ttc", "Futura.ttc",
    "GillSans.ttc", "Optima.ttc", "Palatino.ttc", "Baskerville.ttc",
    "Geneva.ttf", "PingFang.ttc", "Hiragino Sans GB.ttc",
    "AppleSDGothicNeo.ttc", "Symbol.ttf", "Apple Symbols.ttf",
    "Arial.ttf", "Arial Bold.ttf", "Times New Roman.ttf", "Courier New.ttf",
    "Georgia.ttf", "Tahoma.ttf", "Verdana.ttf", "Trebuchet MS.ttf",
    "Impact.ttf", "Comic Sans MS.ttf",
)


def sync_fonts(target_root: Path) -> int:
    copied = 0
    if sys.platform == "win32":
        src_dir = Path("C:/Windows/Fonts")
        dst_dir = target_root / "windows"
        dst_dir.mkdir(parents=True, exist_ok=True)
        index = {p.name.lower(): p for p in src_dir.iterdir() if p.is_file()}
        for name in WINDOWS_STOCK_FILES:
            src = index.get(name.lower())
            if src is not None:
                shutil.copy2(src, dst_dir / src.name)
                copied += 1
        print(f"[OK] Synced {copied} Windows stock fonts into {dst_dir}")
    elif sys.platform == "darwin":
        src_dirs = (
            Path("/System/Library/Fonts"),
            Path("/System/Library/Fonts/Supplemental"),
            Path("/Library/Fonts"),
        )
        dst_dir = target_root / "macos"
        dst_dir.mkdir(parents=True, exist_ok=True)
        index: dict[str, Path] = {}
        for sd in src_dirs:
            if sd.is_dir():
                for p in sd.iterdir():
                    if p.is_file() and p.name.lower() not in index:
                        index[p.name.lower()] = p
        for name in MACOS_STOCK_FILES:
            src = index.get(name.lower())
            if src is not None:
                shutil.copy2(src, dst_dir / src.name)
                copied += 1
        print(f"[OK] Synced {copied} macOS stock fonts into {dst_dir}")
    else:
        dst_dir = target_root / "linux"
        dst_dir.mkdir(parents=True, exist_ok=True)
        for sd in (
            Path("/usr/share/fonts/truetype/ubuntu"),
            Path("/usr/share/fonts/truetype/dejavu"),
            Path("/usr/share/fonts/truetype/liberation2"),
            Path("/usr/share/fonts/truetype/freefont"),
            Path("/usr/share/fonts/truetype/noto"),
        ):
            if not sd.is_dir():
                continue
            for p in sorted(sd.iterdir()):
                if p.is_file() and p.suffix.lower() in (".ttf", ".otf", ".ttc"):
                    shutil.copy2(p, dst_dir / p.name)
                    copied += 1
        print(f"[OK] Synced {copied} Linux open-source fonts into {dst_dir}")
    return copied


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync local stock OS fonts into Aether Nebula bin/fonts/<os>/."
    )
    parser.add_argument(
        "--dest",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "PrivateBrowserManager" / "bin" / "fonts",
        help="Target bin/fonts root directory",
    )
    args = parser.parse_args()
    sync_fonts(args.dest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
