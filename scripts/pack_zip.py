#!/usr/bin/env python3
"""Append a directory of assets as a max-compressed Cosmopolitan-compatible ZIP payload onto an APE binary."""
import os
import sys
import zipfile
import zlib


def strip_pem_comments(raw: bytes) -> bytes:
    """Keep only PEM certificate blocks (valid standard PEM, strips comments & blank lines)."""
    out = []
    in_cert = False
    for line in raw.splitlines():
        s = line.strip()
        if s == b"-----BEGIN CERTIFICATE-----":
            in_cert = True
            out.append(s)
        elif s == b"-----END CERTIFICATE-----":
            out.append(s)
            in_cert = False
        elif in_cert and s:
            out.append(s)
    return b"\n".join(out) + b"\n" if out else raw


def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <target_ape_bin> <assets_dir>", file=sys.stderr)
        return 2

    target_bin = sys.argv[1]
    assets_dir = sys.argv[2]

    # Mode 'a' preserves the APE executable prefix and calculates relative offsets.
    with zipfile.ZipFile(
        target_bin, "a", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as zf:
        existing = set(zf.namelist())
        added_dirs = set()
        for root, _, files in os.walk(assets_dir):
            for fname in sorted(files):
                full_path = os.path.join(root, fname)
                arc_name = os.path.relpath(full_path, assets_dir).replace("\\", "/")
                if arc_name.startswith("brand/") or arc_name == "oauth-client.json":
                    continue
                if arc_name in existing:
                    continue

                # Ensure Unix parent directory entries exist for Cosmopolitan /zip/ opendir()
                parts = arc_name.split("/")[:-1]
                cur = ""
                for part in parts:
                    cur += part + "/"
                    if cur not in existing and cur not in added_dirs:
                        dinfo = zipfile.ZipInfo(cur)
                        dinfo.create_system = 3  # Unix
                        dinfo.external_attr = (0o40755 << 16) | 0x10
                        zf.writestr(dinfo, b"", compress_type=zipfile.ZIP_STORED)
                        added_dirs.add(cur)

                with open(full_path, "rb") as f:
                    data = f.read()
                if arc_name == "certs/cacert.pem":
                    data = strip_pem_comments(data)

                finfo = zipfile.ZipInfo(arc_name)
                finfo.create_system = 3  # Unix
                finfo.external_attr = 0o100644 << 16
                # Store incompressible files (e.g. PNG) if deflate does not shrink them.
                comp_probe = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
                deflated = comp_probe.compress(data) + comp_probe.flush()
                if len(deflated) < len(data):
                    zf.writestr(
                        finfo,
                        data,
                        compress_type=zipfile.ZIP_DEFLATED,
                        compresslevel=9,
                    )
                else:
                    zf.writestr(finfo, data, compress_type=zipfile.ZIP_STORED)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
