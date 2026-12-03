#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SKIP_BUILD=0
for arg in "$@"; do
  case "$arg" in
    --skip-build)
      SKIP_BUILD=1
      ;;
    -h|--help)
      echo "Usage: $0 [--skip-build]"
      echo "Env: APP_VERSION, APP_BUILD, CODESIGN_IDENTITY, NOTARY_PROFILE, MIHOMO_BIN, SWIFT_ARCHS"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

APP_VERSION="${APP_VERSION:-0.1.0}"
APP_BUILD="${APP_BUILD:-1}"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
NOTARY_PROFILE="${NOTARY_PROFILE:-}"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  APP_VERSION="$APP_VERSION" \
  APP_BUILD="$APP_BUILD" \
  CODESIGN_IDENTITY="$CODESIGN_IDENTITY" \
  "$ROOT_DIR/scripts/build-app.sh"
fi

APP_DIR="$ROOT_DIR/dist/RouteGuard.app"
if [[ ! -d "$APP_DIR" ]]; then
  echo "Error: $APP_DIR does not exist. Run scripts/build-app.sh first." >&2
  exit 1
fi

plutil -lint "$APP_DIR/Contents/Info.plist" >/dev/null
codesign --verify --deep --strict "$APP_DIR"

ARCH_TAG="$(uname -m)"
if command -v lipo >/dev/null 2>&1 && [[ -f "$APP_DIR/Contents/MacOS/RouteGuard" ]]; then
  RAW_ARCHS="$(lipo -archs "$APP_DIR/Contents/MacOS/RouteGuard" 2>/dev/null || true)"
  WORD_COUNT="$(echo "$RAW_ARCHS" | wc -w | tr -d ' ')"
  if [[ "$WORD_COUNT" -gt 1 ]]; then
    ARCH_TAG="universal"
  elif [[ "$WORD_COUNT" -eq 1 ]]; then
    ARCH_TAG="$(echo "$RAW_ARCHS" | tr -d '[:space:]')"
  fi
fi

DMG_NAME="RouteGuard-${APP_VERSION}-${ARCH_TAG}.dmg"
DMG_PATH="$ROOT_DIR/dist/$DMG_NAME"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/routeguard-dmg.XXXXXX")"
cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

echo "==> Staging DMG contents..."
ditto "$APP_DIR" "$STAGE_DIR/RouteGuard.app"
ln -s /Applications "$STAGE_DIR/Applications"

echo "==> Creating compressed DMG at $DMG_PATH..."
rm -f "$DMG_PATH" "${DMG_PATH}.sha256"
hdiutil create \
  -volname "RouteGuard" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  -imagekey zlib-level=9 \
  "$DMG_PATH" >/dev/null

if [[ "$CODESIGN_IDENTITY" != "-" ]]; then
  echo "==> Signing DMG with Developer ID..."
  codesign --force --timestamp --sign "$CODESIGN_IDENTITY" "$DMG_PATH"
fi

if [[ -n "$NOTARY_PROFILE" ]]; then
  echo "==> Submitting DMG for notarization (profile=${NOTARY_PROFILE})..."
  xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
  echo "==> Stapling notarization ticket..."
  xcrun stapler staple "$DMG_PATH"
fi

echo "==> Verifying DMG..."
hdiutil verify "$DMG_PATH" >/dev/null

(cd "$ROOT_DIR/dist" && shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256")

echo "==> DMG ready: $DMG_PATH"
cat "${DMG_PATH}.sha256"
