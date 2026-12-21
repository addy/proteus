#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TP_DIR="$ROOT_DIR/third_party"
CACHE_DIR="$TP_DIR/.cache"
CERT_DIR="$ROOT_DIR/assets/certs"
SUMS_FILE="$ROOT_DIR/scripts/deps.sha256"

FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    -h|--help)
      echo "Usage: $0 [--force]"
      echo "  Downloads and unpacks cosmocc, the C libraries and cacert.pem."
      echo "  --force: do it again even if they are already there"
      exit 0
      ;;
  esac
done

# Pinned versions (override via env vars if needed). Every file needs its checksum in deps.sha256.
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

CACERT_DATE="${CACERT_DATE:-2026-12-03}"
CACERT_URL="${CACERT_URL:-https://curl.se/ca/cacert-${CACERT_DATE}.pem}"

# QuickJS-NG & libgrapheme
QUICKJS_VER="${QUICKJS_VER:-v0.18.0}"
QUICKJS_URL="${QUICKJS_URL:-https://github.com/quickjs-ng/quickjs/archive/refs/tags/${QUICKJS_VER}.tar.gz}"

LIBGRAPHEME_VER="${LIBGRAPHEME_VER:-2.0.2}"
LIBGRAPHEME_URL="${LIBGRAPHEME_URL:-https://dl.suckless.org/libgrapheme/libgrapheme-${LIBGRAPHEME_VER}.tar.gz}"

mkdir -p "$TP_DIR" "$CACHE_DIR" "$CERT_DIR"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

listed_sha256() {
  awk -v name="$1" '$2 == name {print $1}' "$SUMS_FILE"
}

# Fails unless the file has the checksum that deps.sha256 lists for this name.
check_sha256() {
  local file="$1" name="$2" expected actual
  expected="$(listed_sha256 "$name")"
  actual="$(sha256_file "$file")"
  if [[ -n "$expected" && "$actual" == "$expected" ]]; then
    return 0
  fi
  echo "Error: $file doesn't have the SHA-256 listed for $name in scripts/deps.sha256." >&2
  echo "  listed: ${expected:-nothing}" >&2
  echo "  actual: ${actual:-unknown}" >&2
  return 1
}

# Makes sure that a checked copy of the file is in the cache.
fetch() {
  local url="$1" name="$2"
  local file="$CACHE_DIR/$name"
  if [[ "$FORCE" -eq 0 && -s "$file" ]]; then
    if ! check_sha256 "$file" "$name"; then
      echo "Delete it to download it again." >&2
      exit 1
    fi
    echo "==> Cached: $name"
    return
  fi
  echo "==> Downloading $url"
  curl -fsSL --retry 3 --retry-delay 2 "$url" -o "$file.tmp"
  if ! check_sha256 "$file.tmp" "$name"; then
    rm -f "$file.tmp"
    exit 1
  fi
  mv "$file.tmp" "$file"
}

# Unpacks a checked archive into third_party/<folder>. The folder remembers the checksum of its
# archive, so a new version replaces it.
install_dep() {
  local folder="$1" url="$2" name="$3" unzip_option="${4:-}"
  local dir="$TP_DIR/$folder" sum ready=0
  sum="$(listed_sha256 "$name")"
  if [[ "$FORCE" -eq 0 && -n "$sum" && -f "$dir/.sha256" && "$(cat "$dir/.sha256")" == "$sum" ]]; then
    ready=1
  fi
  if [[ "$ready" -eq 0 || -e "$CACHE_DIR/$name" ]]; then
    fetch "$url" "$name"
  fi
  if [[ "$ready" -eq 1 ]]; then
    echo "==> Ready: $folder"
    return
  fi
  echo "==> Unpacking $name..."
  rm -rf "$dir.new" "$dir.old"
  mkdir -p "$dir.new"
  case "$name" in
    *.zip) unzip -q ${unzip_option:+"$unzip_option"} "$CACHE_DIR/$name" -d "$dir.new" ;;
    *) tar -xf "$CACHE_DIR/$name" --strip-components=1 -C "$dir.new" ;;
  esac
  echo "$sum" >"$dir.new/.sha256"
  if [[ -e "$dir" ]]; then mv "$dir" "$dir.old"; fi
  mv "$dir.new" "$dir"
  rm -rf "$dir.old"
}

# 1. cosmocc
install_dep cosmocc "$COSMOCC_URL" "cosmocc-${COSMOCC_VER}.zip"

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

# 2. C libraries. The mbedtls release tarball includes generated sources; quickjs-ng is for Code Mode
# and JS/TS plugins, libgrapheme for the width of characters in the TUI.
install_dep mbedtls "$MBEDTLS_URL" "mbedtls-${MBEDTLS_VER}.tar.bz2"
install_dep yyjson "$YYJSON_URL" "yyjson-${YYJSON_VER}.tar.gz"
install_dep miniz "$MINIZ_URL" "miniz-${MINIZ_VER}.zip"
install_dep sqlite "$SQLITE_URL" "sqlite-amalgamation-${SQLITE_VER}.zip" -j  # without its folder
install_dep quickjs-ng "$QUICKJS_URL" "quickjs-${QUICKJS_VER}.tar.gz"
install_dep libgrapheme "$LIBGRAPHEME_URL" "libgrapheme-${LIBGRAPHEME_VER}.tar.gz"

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

# 3. Mozilla CA bundle
cacert="cacert-${CACERT_DATE}.pem"
if [[ "$FORCE" -eq 1 || -e "$CACHE_DIR/$cacert" ]] ||
   ! check_sha256 "$CERT_DIR/cacert.pem" "$cacert" 2>/dev/null; then
  fetch "$CACERT_URL" "$cacert"
  cp "$CACHE_DIR/$cacert" "$CERT_DIR/cacert.pem"
fi
echo "==> Ready: assets/certs/cacert.pem"

echo "Done. Every file has the SHA-256 listed in scripts/deps.sha256."
