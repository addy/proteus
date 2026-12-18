#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TP_DIR="$ROOT_DIR/third_party"
CACHE_DIR="$TP_DIR/.cache"
CERT_DIR="$ROOT_DIR/assets/certs"

FORCE=0
FETCH_ALL=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --all)   FETCH_ALL=1 ;;
    -h|--help)
      echo "Usage: $0 [--all] [--force]"
      echo "  default: fetches Milestone 1 deps (cosmocc, mbedtls, yyjson, miniz, cacert.pem)"
      echo "  --all:   also fetches M2-M4 deps (quickjs-ng, sqlite, libgrapheme)"
      echo "  --force: re-download and re-extract existing dependencies"
      exit 0
      ;;
  esac
done

# Pinned versions (override via env vars if needed)
COSMOCC_VER="${COSMOCC_VER:-4.0.2}"
COSMOCC_URL="${COSMOCC_URL:-https://cosmo.zip/pub/cosmocc/cosmocc-${COSMOCC_VER}.zip}"

MBEDTLS_VER="${MBEDTLS_VER:-3.6.3}"
MBEDTLS_URL="${MBEDTLS_URL:-https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VER}/mbedtls-${MBEDTLS_VER}.tar.bz2}"

YYJSON_VER="${YYJSON_VER:-0.13.0}"
YYJSON_URL="${YYJSON_URL:-https://github.com/ibireme/yyjson/archive/refs/tags/${YYJSON_VER}.tar.gz}"

MINIZ_VER="${MINIZ_VER:-3.1.2}"
MINIZ_URL="${MINIZ_URL:-https://github.com/richgel999/miniz/releases/download/${MINIZ_VER}/miniz-${MINIZ_VER}.zip}"

SQLITE_YEAR="${SQLITE_YEAR:-2026}"
SQLITE_VER="${SQLITE_VER:-3530000}"
SQLITE_URL="${SQLITE_URL:-https://sqlite.org/${SQLITE_YEAR}/sqlite-amalgamation-${SQLITE_VER}.zip}"

CACERT_URL="${CACERT_URL:-https://curl.se/ca/cacert.pem}"

# QuickJS-NG & libgrapheme
QUICKJS_VER="${QUICKJS_VER:-v0.18.0}"
QUICKJS_URL="${QUICKJS_URL:-https://github.com/quickjs-ng/quickjs/archive/refs/tags/${QUICKJS_VER}.tar.gz}"

LIBGRAPHEME_VER="${LIBGRAPHEME_VER:-2.0.2}"
LIBGRAPHEME_URL="${LIBGRAPHEME_URL:-https://dl.suckless.org/libgrapheme/libgrapheme-${LIBGRAPHEME_VER}.tar.gz}"

mkdir -p "$TP_DIR" "$CACHE_DIR" "$CERT_DIR"

download() {
  local url="$1"
  local dest="$2"
  if [[ "$FORCE" -eq 1 || ! -s "$dest" ]]; then
    echo "==> Downloading $url"
    curl -fsSL --retry 3 --retry-delay 2 "$url" -o "$dest.tmp"
    mv "$dest.tmp" "$dest"
  else
    echo "==> Cached: $(basename "$dest")"
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 1. cosmocc
if [[ "$FORCE" -eq 1 || ! -x "$TP_DIR/cosmocc/bin/cosmoc++" ]]; then
  download "$COSMOCC_URL" "$CACHE_DIR/cosmocc-${COSMOCC_VER}.zip"
  rm -rf "$TP_DIR/cosmocc"
  mkdir -p "$TP_DIR/cosmocc"
  echo "==> Extracting cosmocc ${COSMOCC_VER}..."
  unzip -q "$CACHE_DIR/cosmocc-${COSMOCC_VER}.zip" -d "$TP_DIR/cosmocc"
else
  echo "==> Ready: cosmocc"
fi

# On WSL2 with WSLInterop binfmt_misc (and no /proc/sys/fs/binfmt_misc/APE),
# Linux tries to launch MZ-prefixed toolchain binaries under Windows.
# Assimilating cosmocc's own host toolchain binaries to native Linux ELF
# makes cosmocc run natively with zero sudo; our compiled output remains a fat APE.
if [[ -f /proc/sys/fs/binfmt_misc/WSLInterop && ! -f /proc/sys/fs/binfmt_misc/APE ]]; then
  APE_LOADER="$TP_DIR/cosmocc/bin/ape-x86_64.elf"
  ASSIMILATE="$TP_DIR/cosmocc/bin/assimilate"
  if [[ -x "$APE_LOADER" && -f "$ASSIMILATE" ]]; then
    echo "==> WSL2 detected without APE binfmt_misc: assimilating cosmocc host tools to Linux ELF..."
    python3 - "$TP_DIR/cosmocc" "$APE_LOADER" "$ASSIMILATE" <<'PY'
import os, subprocess, sys
root, loader, assim = sys.argv[1], sys.argv[2], sys.argv[3]
scan_dirs = [
    os.path.join(root, "bin"),
    os.path.join(root, "libexec"),
    os.path.join(root, "x86_64-linux-cosmo", "bin"),
    os.path.join(root, "aarch64-linux-cosmo", "bin"),
]
targets = []
for d in scan_dirs:
    if not os.path.isdir(d):
        continue
    for dp, _, files in os.walk(d):
        for fn in files:
            p = os.path.join(dp, fn)
            if os.path.islink(p) or fn == "assimilate":
                continue
            try:
                with open(p, "rb") as f:
                    magic = f.read(6)
                if magic in (b"MZqFpD", b"jartsr"):
                    targets.append(p)
            except OSError:
                pass
if targets:
    subprocess.check_call([loader, assim, "-c", "-e", "-x"] + targets)
    print(f"    Assimilated {len(targets)} cosmocc host binaries.")
else:
    print("    Already assimilated.")
PY
  fi
fi

# 2. mbedtls (official release tarball includes pre-generated sources)
if [[ "$FORCE" -eq 1 || ! -d "$TP_DIR/mbedtls/library" ]]; then
  download "$MBEDTLS_URL" "$CACHE_DIR/mbedtls-${MBEDTLS_VER}.tar.bz2"
  rm -rf "$TP_DIR/mbedtls"
  mkdir -p "$TP_DIR/mbedtls"
  echo "==> Extracting mbedtls ${MBEDTLS_VER}..."
  tar -xjf "$CACHE_DIR/mbedtls-${MBEDTLS_VER}.tar.bz2" --strip-components=1 -C "$TP_DIR/mbedtls"
else
  echo "==> Ready: mbedtls"
fi

# 3. yyjson
if [[ "$FORCE" -eq 1 || ! -f "$TP_DIR/yyjson/src/yyjson.c" ]]; then
  download "$YYJSON_URL" "$CACHE_DIR/yyjson-${YYJSON_VER}.tar.gz"
  rm -rf "$TP_DIR/yyjson"
  mkdir -p "$TP_DIR/yyjson"
  echo "==> Extracting yyjson ${YYJSON_VER}..."
  tar -xzf "$CACHE_DIR/yyjson-${YYJSON_VER}.tar.gz" --strip-components=1 -C "$TP_DIR/yyjson"
else
  echo "==> Ready: yyjson"
fi

# 4. miniz (amalgamated release zip)
if [[ "$FORCE" -eq 1 || ! -f "$TP_DIR/miniz/miniz.c" ]]; then
  download "$MINIZ_URL" "$CACHE_DIR/miniz-${MINIZ_VER}.zip"
  rm -rf "$TP_DIR/miniz"
  mkdir -p "$TP_DIR/miniz"
  echo "==> Extracting miniz ${MINIZ_VER}..."
  unzip -q "$CACHE_DIR/miniz-${MINIZ_VER}.zip" -d "$TP_DIR/miniz"
else
  echo "==> Ready: miniz"
fi

# 5. SQLite3 amalgamation
if [[ "$FORCE" -eq 1 || ! -f "$TP_DIR/sqlite/sqlite3.c" ]]; then
  download "$SQLITE_URL" "$CACHE_DIR/sqlite-amalgamation-${SQLITE_VER}.zip"
  rm -rf "$TP_DIR/sqlite"
  mkdir -p "$TP_DIR/sqlite"
  echo "==> Extracting sqlite3 ${SQLITE_VER}..."
  unzip -q -j "$CACHE_DIR/sqlite-amalgamation-${SQLITE_VER}.zip" -d "$TP_DIR/sqlite"
else
  echo "==> Ready: sqlite3"
fi

# 6. QuickJS-NG (Code Mode sandbox + in-process JS/TS plugins)
if [[ "$FORCE" -eq 1 || ! -f "$TP_DIR/quickjs-ng/quickjs.c" ]]; then
  download "$QUICKJS_URL" "$CACHE_DIR/quickjs-${QUICKJS_VER}.tar.gz"
  rm -rf "$TP_DIR/quickjs-ng"
  mkdir -p "$TP_DIR/quickjs-ng"
  echo "==> Extracting quickjs-ng ${QUICKJS_VER}..."
  tar -xzf "$CACHE_DIR/quickjs-${QUICKJS_VER}.tar.gz" --strip-components=1 -C "$TP_DIR/quickjs-ng"
else
  echo "==> Ready: quickjs-ng"
fi

# 7. libgrapheme (Unicode grapheme cluster segmentation for TUI)
if [[ "$FORCE" -eq 1 || ! -f "$TP_DIR/libgrapheme/grapheme.h" ]]; then
  download "$LIBGRAPHEME_URL" "$CACHE_DIR/libgrapheme-${LIBGRAPHEME_VER}.tar.gz"
  rm -rf "$TP_DIR/libgrapheme"
  mkdir -p "$TP_DIR/libgrapheme"
  echo "==> Extracting libgrapheme ${LIBGRAPHEME_VER}..."
  tar -xzf "$CACHE_DIR/libgrapheme-${LIBGRAPHEME_VER}.tar.gz" --strip-components=1 -C "$TP_DIR/libgrapheme"
else
  echo "==> Ready: libgrapheme"
fi

# Generate libgrapheme's Unicode 15 grapheme cluster table (gen/character.h) once
if [[ "$FORCE" -eq 1 || ! -s "$TP_DIR/libgrapheme/gen/character.h" ]]; then
  echo "==> Generating libgrapheme/gen/character.h..."
  (
    cd "$TP_DIR/libgrapheme"
    if command -v cc >/dev/null 2>&1; then
      cc -O2 -o gen/character_gen gen/character.c gen/util.c
      ./gen/character_gen > gen/character.h
      rm -f gen/character_gen
    else
      "$TP_DIR/cosmocc/bin/cosmocc" -O2 -o gen/character_gen.com gen/character.c gen/util.c
      if [[ -f /proc/sys/fs/binfmt_misc/WSLInterop && ! -f /proc/sys/fs/binfmt_misc/APE ]]; then
        "$TP_DIR/cosmocc/bin/ape-x86_64.elf" ./gen/character_gen.com > gen/character.h
      else
        ./gen/character_gen.com > gen/character.h
      fi
      rm -f gen/character_gen.com gen/character_gen.com.dbg
    fi
  )
fi

# 8. Mozilla CA bundle
if [[ "$FORCE" -eq 1 || ! -s "$CERT_DIR/cacert.pem" ]]; then
  download "$CACERT_URL" "$CERT_DIR/cacert.pem"
else
  echo "==> Ready: assets/certs/cacert.pem"
fi

echo ""
echo "Dependency checksums:"
for f in "$CACHE_DIR"/* "$CERT_DIR/cacert.pem"; do
  [[ -f "$f" ]] && printf "  %-32s %s\n" "$(basename "$f")" "$(sha256_file "$f")"
done
echo "Done."
