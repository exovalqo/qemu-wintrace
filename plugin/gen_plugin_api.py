#!/usr/bin/env python3
"""Generate a QEMU plugin import definition from ``qemu-plugin.h``.

QEMU's Windows builds expose the TCG plugin API from the main executable and
ship a MinGW delay-load import library named ``libqemu_plugin_api.a`` for
out-of-tree plugins.  An installed QEMU package does not always include that
library, so this helper recreates it from the vendored header:

    python gen_plugin_api.py --header third_party/qemu-plugin.h \
        --def build/qemu_plugin_api.def \
        --dlltool dlltool --out-lib build/libqemu_plugin_api.a

This mirrors ``plugins/meson.build`` in the QEMU tree.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_PREPROC_RE = re.compile(r"^[ \t]*#.*$", re.MULTILINE)
_SYMBOL_RE = re.compile(r"\b(qemu_plugin_[A-Za-z0-9_]+)\s*\(")


def extract_symbols(header_text: str) -> List[str]:
    """Return sorted unique ``qemu_plugin_*`` function names in the header."""

    stripped = _COMMENT_RE.sub("", header_text)
    # Drop preprocessor lines so function-like macros such as
    # qemu_plugin_scoreboard_u64(score) are not mistaken for API functions.
    stripped = _PREPROC_RE.sub("", stripped)
    names = set(_SYMBOL_RE.findall(stripped))
    # Exclude names that are typedefs or otherwise not linker symbols, and
    # qemu_plugin_install which the plugin exports itself.
    names = {
        name
        for name in names
        if not name.endswith("_t") and name != "qemu_plugin_install"
    }
    return sorted(names)


def render_def(symbols: List[str]) -> str:
    lines = ["EXPORTS"]
    lines.extend("    %s" % name for name in symbols)
    return "\n".join(lines) + "\n"


def build_delaylib(def_path: Path, out_lib: Path, dlltool: str) -> None:
    out_lib.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        dlltool,
        "--input-def",
        str(def_path),
        "--output-delaylib",
        str(out_lib),
        "--dllname",
        "qemu.exe",
    ]
    subprocess.run(cmd, check=True)


def main(argv: List[str] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--header",
        type=Path,
        default=Path(__file__).resolve().parent / "third_party" / "qemu-plugin.h",
        help="path to qemu-plugin.h",
    )
    parser.add_argument("--def", dest="def_path", type=Path, help="write a .def file here")
    parser.add_argument("--out-lib", type=Path, help="write a MinGW delay-load import library here")
    parser.add_argument(
        "--dlltool",
        help="dlltool executable (required with --out-lib); defaults to dlltool on PATH",
    )
    parser.add_argument("--list", action="store_true", help="print extracted symbol names")
    args = parser.parse_args(argv)

    try:
        header_text = args.header.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print("error: cannot read %s: %s" % (args.header, exc), file=sys.stderr)
        return 1
    symbols = extract_symbols(header_text)
    if not symbols:
        print("error: no qemu_plugin_* symbols found in %s" % args.header, file=sys.stderr)
        return 1

    if args.list:
        print("\n".join(symbols))
    if args.def_path:
        args.def_path.parent.mkdir(parents=True, exist_ok=True)
        args.def_path.write_text(render_def(symbols), encoding="utf-8")
        print("wrote %s (%d symbols)" % (args.def_path, len(symbols)))
    if args.out_lib:
        if not args.def_path:
            print("error: --out-lib requires --def", file=sys.stderr)
            return 2
        dlltool = args.dlltool or shutil.which("dlltool")
        if not dlltool:
            print(
                "error: dlltool not found; install binutils (MSYS2 mingw-w64) "
                "or pass --dlltool",
                file=sys.stderr,
            )
            return 2
        try:
            build_delaylib(args.def_path, args.out_lib, dlltool)
        except (OSError, subprocess.CalledProcessError) as exc:
            print("error: dlltool failed: %s" % exc, file=sys.stderr)
            return 1
        print("wrote %s" % args.out_lib)
    if not args.list and not args.def_path and not args.out_lib:
        print("\n".join(symbols))
    return 0


if __name__ == "__main__":
    sys.exit(main())
