#!/usr/bin/env python3
"""Append a directory of assets as a ZIP payload onto an APE binary."""
import os
import sys
import zipfile


def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <target_ape_bin> <assets_dir>", file=sys.stderr)
        return 2

    target_bin = sys.argv[1]
    assets_dir = sys.argv[2]

    # Mode 'a' preserves the APE executable prefix and calculates relative offsets.
    with zipfile.ZipFile(target_bin, "a", compression=zipfile.ZIP_DEFLATED) as zf:
        existing = set(zf.namelist())
        for root, _, files in os.walk(assets_dir):
            for fname in sorted(files):
                full_path = os.path.join(root, fname)
                arc_name = os.path.relpath(full_path, assets_dir).replace("\\", "/")
                if arc_name.startswith("brand/") or arc_name == "oauth-client.json":
                    continue
                if arc_name in existing:
                    continue
                zf.write(full_path, arc_name)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
