#!/usr/bin/env bash
# Signs a Crystal Launcher release archive into an Ed25519 manifest JSON verified by
# both Crystal Launcher 1.2.9 (Windows `launcher-update.json`) and 1.3.0+ (Windows + Linux).
#
# Example:
#   ./scripts/sign-release.sh \
#     --archive dist/Crystal-Launcher-1.3.0-Windows-x86_64.zip \
#     --platform windows-x86_64 \
#     --version 1.3.0 \
#     --key ~/.keys/crystal-ed25519-private.pem
set -euo pipefail

ARCHIVE=""
PLATFORM=""
VERSION=""
KEY=""
OUT=""
BASE_URL="https://github.com/Offset437/FFXI-Crystal-Launcher/releases/download"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --archive)  ARCHIVE="$2"; shift 2 ;;
        --platform) PLATFORM="$2"; shift 2 ;;
        --version)  VERSION="$2"; shift 2 ;;
        --key)      KEY="$2"; shift 2 ;;
        --out)      OUT="$2"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

[[ -f "$ARCHIVE" && -n "$PLATFORM" && -n "$VERSION" && -f "$KEY" ]] || {
    echo "Usage: $0 --archive <file> --platform <windows-x86_64|linux-x86_64> --version <1.3.x> --key <ed25519.pem> [--out <json>]" >&2
    exit 2
}

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
    echo "Invalid SemVer --version (rejected for JSON/URL safety): $VERSION" >&2
    exit 2
fi

FILENAME="$(basename "$ARCHIVE")"
if [[ ! "$FILENAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*\.(zip|tar\.gz)$ || "$FILENAME" == *..* ]]; then
    echo "Invalid archive filename (rejected for JSON/URL safety): $FILENAME" >&2
    exit 2
fi

case "$PLATFORM" in
    windows-x86_64)
        [[ "$FILENAME" == *.zip ]] || { echo "Expected .zip archive for windows-x86_64: $FILENAME" >&2; exit 2; }
        DEFAULT_OUT="$(dirname "$ARCHIVE")/launcher-update.json"
        ;;
    linux-x86_64)
        [[ "$FILENAME" == *.tar.gz ]] || { echo "Expected .tar.gz archive for linux-x86_64: $FILENAME" >&2; exit 2; }
        DEFAULT_OUT="$(dirname "$ARCHIVE")/launcher-update-linux-x86_64.json"
        ;;
    *) echo "Unsupported platform: $PLATFORM" >&2; exit 2 ;;
esac

OUT="${OUT:-$DEFAULT_OUT}"
URL="${BASE_URL}/v${VERSION}/${FILENAME}"
SIZE="$(stat -c%s "$ARCHIVE")"
SHA256="$(sha256sum "$ARCHIVE" | awk '{ print $1 }')"

if [[ ! "$SIZE" =~ ^[1-9][0-9]*$ ]]; then
    echo "Invalid or empty archive size: $SIZE" >&2
    exit 1
fi
if [[ ! "$SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Invalid SHA-256 digest: $SHA256" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PAYLOAD="$(printf '{"format":1,"platform":"%s","version":"%s","url":"%s","size":%s,"sha256":"%s"}' \
    "$PLATFORM" "$VERSION" "$URL" "$SIZE" "$SHA256")"
printf '%s' "$PAYLOAD" > "$TMP/payload"
openssl pkeyutl -sign -rawin -inkey "$KEY" -in "$TMP/payload" -out "$TMP/sig.bin"
SIG_HEX="$(od -An -tx1 -v "$TMP/sig.bin" | tr -d ' \n')"
if [[ ! "$SIG_HEX" =~ ^[0-9a-f]{128}$ ]]; then
    echo "Invalid Ed25519 signature output length" >&2
    exit 1
fi

ESCAPED_PAYLOAD="${PAYLOAD//\\/\\\\}"
ESCAPED_PAYLOAD="${ESCAPED_PAYLOAD//\"/\\\"}"
printf '{\n  "payload": "%s",\n  "signature": "%s"\n}\n' "$ESCAPED_PAYLOAD" "$SIG_HEX" > "$OUT"
echo "Signed $OUT (url=$URL, size=$SIZE, sha256=$SHA256)"
