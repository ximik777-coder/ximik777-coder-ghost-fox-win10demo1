#!/usr/bin/env bash
# Ghost Fox (kenny.exe) cross-build for Windows 10 x64 from WSL2.
# Usage:  bash scripts/build.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/src"
BUILD="$ROOT/build"
CC="${CC:-x86_64-w64-mingw32-gcc}"
WINDRES="${WINDRES:-x86_64-w64-mingw32-windres}"

command -v "$CC" >/dev/null 2>&1 || {
  echo "error: $CC not found (install mingw-w64: sudo apt install mingw-w64)" >&2
  exit 1
}
command -v "$WINDRES" >/dev/null 2>&1 || {
  echo "error: $WINDRES not found" >&2
  exit 1
}

mkdir -p "$BUILD"

"$WINDRES" -I "$SRC" -O coff -o "$BUILD/kenny_rc.o" "$SRC/kenny.rc"

"$CC" -std=c11 -O2 -Wall -Wextra -Werror \
  -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 \
  -municode -mwindows -static-libgcc -s \
  -o "$BUILD/kenny.exe" \
  "$SRC/main.c" "$SRC/control_api.c" "$SRC/tunnel_mgr.c" "$SRC/profile_gen.c" "$SRC/utils.c" \
  "$BUILD/kenny_rc.o" \
  -lws2_32 -luser32 -lkernel32

cp "$BUILD/kenny.exe" "$ROOT/kenny.exe"
echo "Build OK -> $ROOT/kenny.exe"
