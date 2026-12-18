#!/bin/sh
# Installs a fast native launcher for proteus.com into ~/.local/bin/proteus.
# On macOS Apple Silicon, caches Cosmopolitan's tiny Mach-O APE loader as
# ~/.local/libexec/proteus and compiles a zero-shell-overhead C trampoline so
# `proteus` launches in ~8ms (vs ~90ms through /bin/sh) with process name `proteus`.
set -eu

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRC_BIN="${1:-$REPO_DIR/build/proteus.com}"
PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
LIBEXEC_DIR="$PREFIX/libexec"

if [ ! -f "$SRC_BIN" ]; then
    echo "Error: binary not found: $SRC_BIN (run 'make release' first)" >&2
    exit 1
fi

mkdir -p "$BIN_DIR" "$LIBEXEC_DIR"

OS="$(uname -s)"
ARCH="$(uname -m)"

if [ "$OS" = "Darwin" ] && [ "$ARCH" = "arm64" ]; then
    # Trigger APE loader extraction once if needed, then copy loader as `proteus`.
    /bin/sh "$SRC_BIN" --version >/dev/null
    LOADER=""
    for d in "${TMPDIR:-}" /tmp "$HOME"; do
        [ -n "$d" ] && [ -x "$d/.ape-1.10" ] && LOADER="$d/.ape-1.10" && break
    done
    if [ -n "$LOADER" ]; then
        cp "$LOADER" "$LIBEXEC_DIR/proteus"
        chmod 755 "$LIBEXEC_DIR/proteus"
        if command -v cc >/dev/null 2>&1; then
            TMP_DIR="$(mktemp -d /tmp/proteus_tramp.XXXXXX)"
            TMP_C="$TMP_DIR/tramp.c"
            cat > "$TMP_C" <<EOF
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char **nargv = (char **)malloc((size_t)(argc + 2) * sizeof(char *));
    if (!nargv) return 127;
    nargv[0] = "$LIBEXEC_DIR/proteus";
    nargv[1] = "$SRC_BIN";
    for (int i = 1; i < argc; ++i) nargv[i + 1] = argv[i];
    nargv[argc + 1] = NULL;
    execv("$LIBEXEC_DIR/proteus", nargv);
    return 127;
}
EOF
            cc -Os "$TMP_C" -o "$BIN_DIR/proteus"
            rm -rf "$TMP_DIR"
            chmod 755 "$BIN_DIR/proteus"
            echo "Installed fast direct launcher: $BIN_DIR/proteus -> $SRC_BIN (via $LIBEXEC_DIR/proteus)"
            exit 0
        fi
        printf '#!/bin/sh\nexec "%s/proteus" "%s" "$@"\n' "$LIBEXEC_DIR" "$SRC_BIN" > "$BIN_DIR/proteus"
        chmod 755 "$BIN_DIR/proteus"
        echo "Installed launcher: $BIN_DIR/proteus -> $SRC_BIN (via $LIBEXEC_DIR/proteus)"
        exit 0
    fi
fi

# Fallback (Linux / Intel macOS / BSD): thin exec wrapper
printf '#!/bin/sh\nexec /bin/sh "%s" "$@"\n' "$SRC_BIN" > "$BIN_DIR/proteus"
chmod 755 "$BIN_DIR/proteus"
echo "Installed launcher: $BIN_DIR/proteus -> $SRC_BIN"
