#!/usr/bin/env python3
"""Generate compile_commands.json for clangd/IDE navigation."""
import glob
import json
import os

import platform

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HOST_ARCH = "aarch64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
CXX = os.path.join(ROOT, "third_party", "cosmocc", "bin", f"{HOST_ARCH}-unknown-cosmo-c++")
INCLUDES = [
    "-Isrc",
    "-Ithird_party/yyjson/src",
    "-Ithird_party/miniz",
    "-Ithird_party/sqlite",
    "-Ithird_party/quickjs-ng",
    "-Ithird_party/libgrapheme",
    "-Ithird_party/mbedtls/include",
    "-Ithird_party/mbedtls/library",
]
FLAGS = [
    "-std=c++20",
    "-fno-exceptions",
    "-fno-rtti",
    "-Wall",
    "-Wextra",
    '-DMBEDTLS_USER_CONFIG_FILE="net/proteus_mbedtls_user_config.h"',
] + INCLUDES

entries = []
for pattern in ("src/**/*.cpp", "tests/**/*.cpp"):
    for rel in sorted(glob.glob(pattern, root_dir=ROOT, recursive=True)):
        abs_file = os.path.join(ROOT, rel)
        entries.append(
            {
                "directory": ROOT,
                "file": abs_file,
                "arguments": [CXX] + FLAGS + ["-c", rel],
            }
        )

out_path = os.path.join(ROOT, "compile_commands.json")
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(entries, f, indent=2)
print(f"Wrote {len(entries)} entries to {out_path}")
