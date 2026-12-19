#!/usr/bin/env bash
# Builds a release Linux bundle + tar.gz + SHA-256 checksum for Crystal Launcher:
#   dist/Crystal-Launcher-<version>-Linux-x86_64.tar.gz
#   dist/SHA256SUMS-Linux-x86_64.txt
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SKIP_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --skip-build) SKIP_BUILD=1 ;;
        *) echo "Unknown option: $arg" >&2; exit 2 ;;
    esac
done

VERSION="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ { print $2; exit }' Cargo.toml)"
if [[ -z "$VERSION" ]]; then
    echo "Could not read workspace version from Cargo.toml" >&2
    exit 1
fi

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
HOST_BIN="$TARGET_DIR/i686-pc-windows-gnu/release/pol.exe"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
    SEP=$'\x1f'
    ENCODED_FLAGS=""
    if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
        ENCODED_FLAGS="$CARGO_ENCODED_RUSTFLAGS"
    elif [[ -n "${RUSTFLAGS:-}" ]]; then
        read -r -a _rf <<< "$RUSTFLAGS"
        for _f in "${_rf[@]}"; do
            ENCODED_FLAGS="${ENCODED_FLAGS:+$ENCODED_FLAGS$SEP}$_f"
        done
    fi
    for _remap in \
        "--remap-path-prefix=$HOME=build" \
        "--remap-path-prefix=$ROOT=crystal-launcher" \
        "--remap-path-prefix=$TARGET_DIR=target"; do
        ENCODED_FLAGS="${ENCODED_FLAGS:+$ENCODED_FLAGS$SEP}$_remap"
    done

    echo "[1/3] Building 32-bit Windows host pol.exe (i686-pc-windows-gnu release)..."
    CARGO_ENCODED_RUSTFLAGS="$ENCODED_FLAGS" cargo build --release -p crystal-host --target i686-pc-windows-gnu
    echo "[2/3] Building 64-bit Linux crystal (release, embedding pol.exe + assets)..."
    CARGO_ENCODED_RUSTFLAGS="$ENCODED_FLAGS" CRYSTAL_HOST_EXE="$HOST_BIN" cargo build --release -p crystal-app
fi

APP_BIN="$TARGET_DIR/release/Crystal-Launcher"
[[ -f "$APP_BIN" ]] || { echo "Missing $APP_BIN" >&2; exit 1; }
[[ -f "$HOST_BIN" ]] || { echo "Missing $HOST_BIN" >&2; exit 1; }

# Assert hard non-WEAK GLIBC symbol baseline <= GLIBC_2.34 (SteamOS / Ubuntu 22.04+ / Debian 12+).
BAD_GLIBC="$(LC_ALL=C readelf -V "$APP_BIN" | awk '
    /Name: GLIBC_/ && $0 !~ /Flags:.*WEAK/ {
        for (i = 1; i <= NF; i++) {
            if ($i ~ /^GLIBC_/) {
                ver = substr($i, 7)
                split(ver, p, ".")
                maj = p[1] + 0
                min = p[2] + 0
                if (maj > 2 || (maj == 2 && min > 34)) {
                    print $i
                }
            }
        }
    }
' | sort -u)"
if [[ -n "$BAD_GLIBC" ]]; then
    echo "ERROR: $APP_BIN has hard non-WEAK GLIBC requirement > GLIBC_2.34:" >&2
    echo "$BAD_GLIBC" >&2
    exit 1
fi

# Assert non-empty 32-bit & 64-bit XIris D3D12 shims in OUT_DIR (when build dir exists) and embedded in crystal.
if [[ -d "$TARGET_DIR/release/build" ]]; then
    SHIM32_OUT="$(find "$TARGET_DIR/release/build" -path '*/crystal-core*/out/xiris_d3d12_shim32.dll' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 | cut -d' ' -f2-)"
    if [[ -n "$SHIM32_OUT" ]]; then
        SHIM_OUT_DIR="$(dirname "$SHIM32_OUT")"
        for _shim in "$SHIM_OUT_DIR/xiris_d3d12_shim32.dll" "$SHIM_OUT_DIR/xiris_d3d12_shim64.dll"; do
            if [[ ! -s "$_shim" ]] || (( $(stat -c%s "$_shim") < 4096 )); then
                echo "ERROR: XIris D3D12 shim missing or empty (is mingw-w64-gcc installed?): $_shim" >&2
                exit 1
            fi
            if [[ "$(head -c 2 "$_shim" | od -An -tx1 | tr -d ' \n')" != "4d5a" ]]; then
                echo "ERROR: XIris D3D12 shim is not a valid MZ/PE DLL: $_shim" >&2
                exit 1
            fi
        done
    fi
fi
SHIM_EXPORTS="$( (grep -ao 'D3D12CreateVersionedRootSignatureDeserializer' "$APP_BIN" || true) | wc -l )"
if (( SHIM_EXPORTS < 4 )); then
    echo "ERROR: $APP_BIN is missing embedded non-empty xiris_d3d12_shim32.dll / xiris_d3d12_shim64.dll (found $SHIM_EXPORTS/4 export markers)" >&2
    exit 1
fi

STAGE="$ROOT/dist/Crystal-Launcher-$VERSION-Linux-x86_64"
ARCHIVE="$ROOT/dist/Crystal-Launcher-$VERSION-Linux-x86_64.tar.gz"
rm -rf "$STAGE" "$ARCHIVE"
mkdir -p "$STAGE"

echo "[3/3] Staging Linux bundle and writing archive..."
install -m 0755 "$APP_BIN" "$STAGE/crystal"
install -m 0755 "$HOST_BIN" "$STAGE/pol.exe"
install -m 0644 "$ROOT/assets/crystal.png" "$STAGE/crystal.png"

cat > "$STAGE/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${XDG_DATA_HOME:-$HOME/.local/share}/crystal-launcher"
BIN_DIR="$HOME/.local/bin"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$DEST" "$BIN_DIR" "$APP_DIR"
install -m 0755 "$SRC/crystal" "$DEST/crystal"
install -m 0755 "$SRC/pol.exe" "$DEST/pol.exe"
install -m 0644 "$SRC/crystal.png" "$DEST/crystal.png"
ln -sfn "$DEST/crystal" "$BIN_DIR/crystal"
cat > "$APP_DIR/crystal-launcher.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Crystal Launcher
Comment=FINAL FANTASY XI Multibox Launcher
Exec="$DEST/crystal"
Icon=$DEST/crystal.png
StartupWMClass=crystal-launcher
Terminal=false
Categories=Game;
DESKTOP
echo "Installed Crystal Launcher into $DEST"
EOF
chmod 0755 "$STAGE/install.sh"

tar --owner=0 --group=0 --numeric-owner -C "$ROOT/dist" -czf "$ARCHIVE" "$(basename "$STAGE")"
HASH="$(sha256sum "$ARCHIVE" | awk '{ print $1 }')"
echo "$HASH  $(basename "$ARCHIVE")" > "$ROOT/dist/SHA256SUMS-Linux-x86_64.txt"
SIZE="$(stat -c%s "$ARCHIVE")"
echo "Done! $ARCHIVE ($SIZE bytes, sha256=$HASH)"
