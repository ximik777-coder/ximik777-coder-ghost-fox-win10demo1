#!/usr/bin/env bash
# Ghost Fox dependency downloader (run inside WSL2, from the project root).
# Downloads and unpacks:
#   - LibreWolf Portable (win64)            -> core/
#   - Xray-core (windows-64)                -> dpi/   (xray.exe)
#   - uBlock Origin (.xpi)                  -> profile/extensions/uBlock0@raymondhill.net.xpi
#
# Usage:  bash scripts/setup_deps.sh
# Requirements: bash, curl or wget, unzip, python3 (fallback fetcher).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE="$ROOT/core"
DPI="$ROOT/dpi"
EXT="$ROOT/profile/extensions"
TMP="$ROOT/.deps_tmp"

mkdir -p "$CORE" "$DPI" "$EXT" "$TMP"

# ---------------------------------------------------------------- fetch helper
fetch() { # fetch <url> <outfile>
  local url="$1" out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -L --fail --retry 3 -o "$out" "$url" && return 0
  fi
  if command -v wget >/dev/null 2>&1; then
    wget -O "$out" "$url" && return 0
  fi
  python3 - "$url" "$out" <<'PYEOF'
import sys, urllib.request
url, out = sys.argv[1], sys.argv[2]
req = urllib.request.Request(url, headers={"User-Agent": "ghost-fox-setup/2.0"})
with urllib.request.urlopen(req) as r, open(out, "wb") as f:
    f.write(r.read())
PYEOF
}

json_field() { # json_field <json-file> <regex>
  python3 - "$1" "$2" <<'PYEOF'
import json, re, sys
data = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(sys.argv[2], data)
print(m.group(1) if m else "")
PYEOF
}

fail() { echo "error: $*" >&2; exit 1; }

# ---------------------------------------------------------------- 1. LibreWolf
if [ -f "$CORE/librewolf.exe" ]; then
  echo "[skip] core/librewolf.exe already present"
else
  echo "[..] fetching latest LibreWolf Portable (win64) ..."
  LW_JSON="$TMP/librewolf.json"
  fetch "https://gitlab.com/api/v4/projects/librewolf-community%2Fbrowser%2Fwindows/releases/permalink/latest" \
        "$LW_JSON" || fail "cannot query LibreWolf releases (GitLab API)"
  LW_URL="$(json_field "$LW_JSON" '"direct_url"\s*:\s*"([^"]*librewolf-[^"]*win64-portable[^"]*\.zip)"')"
  [ -z "$LW_URL" ] && LW_URL="$(json_field "$LW_JSON" '"direct_url"\s*:\s*"([^"]*librewolf-[^"]*\.zip)"')"
  [ -z "$LW_URL" ] && fail "cannot find LibreWolf win64 portable zip in release"
  echo "     $LW_URL"
  fetch "$LW_URL" "$TMP/librewolf.zip" || fail "LibreWolf download failed"
  rm -rf "$TMP/librewolf_unp" && mkdir -p "$TMP/librewolf_unp"
  unzip -q "$TMP/librewolf.zip" -d "$TMP/librewolf_unp" || fail "LibreWolf unzip failed"
  LW_DIR="$(find "$TMP/librewolf_unp" -maxdepth 2 -type d -name 'librewolf' | head -1)"
  [ -z "$LW_DIR" ] && LW_DIR="$(find "$TMP/librewolf_unp" -maxdepth 2 -type f -name 'librewolf.exe' -exec dirname {} \; | head -1)"
  [ -z "$LW_DIR" ] && LW_DIR="$TMP/librewolf_unp"
  cp -r "$LW_DIR"/. "$CORE/" || fail "cannot copy LibreWolf into core/"
  echo "[ok] LibreWolf installed into core/"
fi

# ---------------------------------------------------------------- 2. Xray-core
if [ -f "$DPI/xray.exe" ]; then
  echo "[skip] dpi/xray.exe already present"
else
  echo "[..] fetching latest Xray-core (windows-64) ..."
  XR_JSON="$TMP/xray.json"
  fetch "https://api.github.com/repos/XTLS/Xray-core/releases/latest" "$XR_JSON" \
    || fail "cannot query Xray-core releases (GitHub API)"
  XR_URL="$(json_field "$XR_JSON" '"browser_download_url"\s*:\s*"([^"]*Xray-windows-64\.zip)"')"
  [ -z "$XR_URL" ] && fail "cannot find Xray-windows-64.zip asset"
  echo "     $XR_URL"
  fetch "$XR_URL" "$TMP/xray.zip" || fail "Xray-core download failed"
  rm -rf "$TMP/xray_unp" && mkdir -p "$TMP/xray_unp"
  unzip -q "$TMP/xray.zip" -d "$TMP/xray_unp" || fail "Xray unzip failed"
  cp "$TMP/xray_unp/xray.exe" "$DPI/xray.exe" || fail "cannot copy xray.exe into dpi/"
  echo "[ok] Xray-core installed into dpi/"
fi

# ---------------------------------------------------------------- 3. uBlock Origin
if [ -f "$EXT/uBlock0@raymondhill.net.xpi" ]; then
  echo "[skip] profile/extensions/uBlock0@raymondhill.net.xpi already present"
else
  echo "[..] fetching latest uBlock Origin (firefox signed xpi) ..."
  UB_JSON="$TMP/ublock.json"
  fetch "https://api.github.com/repos/gorhill/uBlock/releases/latest" "$UB_JSON" \
    || fail "cannot query uBlock releases (GitHub API)"
  UB_URL="$(json_field "$UB_JSON" '"browser_download_url"\s*:\s*"([^"]*firefox[^"]*\.signed\.xpi)"')"
  [ -z "$UB_URL" ] && UB_URL="$(json_field "$UB_JSON" '"browser_download_url"\s*:\s*"([^"]*firefox[^"]*\.xpi)"')"
  [ -z "$UB_URL" ] && UB_URL="$(json_field "$UB_JSON" '"browser_download_url"\s*:\s*"([^"]*chromium\.zip)"')"
  [ -z "$UB_URL" ] && fail "cannot find uBlock Origin package"
  echo "     $UB_URL"
  fetch "$UB_URL" "$EXT/uBlock0@raymondhill.net.xpi" || fail "uBlock download failed"
  echo "[ok] uBlock Origin installed into profile/extensions/"
fi

rm -rf "$TMP"
echo
echo "All dependencies ready:"
echo "  core/  -> LibreWolf Portable (librewolf.exe)"
echo "  dpi/   -> xray.exe"
echo "  profile/extensions/ -> uBlock0@raymondhill.net.xpi"
echo "Next: bash scripts/build.sh   (builds kenny.exe)"
