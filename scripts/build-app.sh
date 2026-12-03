#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

APP_VERSION="${APP_VERSION:-0.1.0}"
APP_BUILD="${APP_BUILD:-1}"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
MIHOMO_BIN="${MIHOMO_BIN:-}"
SWIFT_ARCHS="${SWIFT_ARCHS:-}"

if [[ -z "${SDKROOT:-}" ]] && [[ ! -d "/Applications/Xcode.app" ]]; then
  if [[ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk" ]]; then
    export SDKROOT="/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk"
  elif [[ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX15.2.sdk" ]]; then
    export SDKROOT="/Library/Developer/CommandLineTools/SDKs/MacOSX15.2.sdk"
  fi
fi

ARCH_FLAGS=()
if [[ -n "$SWIFT_ARCHS" ]]; then
  for arch in $SWIFT_ARCHS; do
    ARCH_FLAGS+=(--arch "$arch")
  done
fi

echo "==> Building RouteGuard, RouteGuardDaemon, and EgressProbe (release) with SDKROOT=${SDKROOT:-default}..."
swift build -c release ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"}

BIN_DIR="$(swift build -c release ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"} --show-bin-path)"
APP_DIR="$ROOT_DIR/dist/RouteGuard.app"
CONTENTS_DIR="$APP_DIR/Contents"

echo "==> Assembling $APP_DIR (v${APP_VERSION} build ${APP_BUILD})..."
rm -rf "$APP_DIR"
mkdir -p "$CONTENTS_DIR/MacOS" "$CONTENTS_DIR/Helpers" "$CONTENTS_DIR/Resources"

cp "$BIN_DIR/RouteGuard" "$CONTENTS_DIR/MacOS/RouteGuard"
cp "$BIN_DIR/EgressProbe" "$CONTENTS_DIR/Helpers/EgressProbe"
cp "$BIN_DIR/RouteGuardDaemon" "$CONTENTS_DIR/Helpers/RouteGuardDaemon"
chmod +x "$CONTENTS_DIR/MacOS/RouteGuard" "$CONTENTS_DIR/Helpers/EgressProbe" "$CONTENTS_DIR/Helpers/RouteGuardDaemon"

echo "==> Generating AppIcon.icns..."
swift "$ROOT_DIR/scripts/generate-icon.swift" "$CONTENTS_DIR/Resources/AppIcon.icns"

MIHOMO_SRC=""
if [[ -n "$MIHOMO_BIN" ]]; then
  if [[ -x "$MIHOMO_BIN" ]]; then
    MIHOMO_SRC="$MIHOMO_BIN"
  else
    echo "Error: MIHOMO_BIN is set to '$MIHOMO_BIN' but is not executable" >&2
    exit 1
  fi
else
  for candidate in \
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo" \
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha" \
    "/opt/homebrew/bin/mihomo" \
    "/usr/local/bin/mihomo"; do
    if [[ -x "$candidate" ]]; then
      MIHOMO_SRC="$candidate"
      break
    fi
  done
fi

if [[ -n "$MIHOMO_SRC" ]]; then
  cp "$MIHOMO_SRC" "$CONTENTS_DIR/Helpers/mihomo"
  chmod +x "$CONTENTS_DIR/Helpers/mihomo"
  echo "==> Bundled embedded mihomo from $MIHOMO_SRC"

  if command -v lipo >/dev/null 2>&1; then
    APP_ARCHS="$(lipo -archs "$CONTENTS_DIR/MacOS/RouteGuard" 2>/dev/null || true)"
    MIHOMO_ARCHS="$(lipo -archs "$CONTENTS_DIR/Helpers/mihomo" 2>/dev/null || true)"
    echo "==> Architectures: RouteGuard=[$APP_ARCHS], mihomo=[$MIHOMO_ARCHS]"
    for req_arch in $APP_ARCHS; do
      if [[ " $MIHOMO_ARCHS " != *" $req_arch "* ]]; then
        echo "Warning: bundled mihomo ($MIHOMO_ARCHS) is missing architecture '$req_arch' present in RouteGuard ($APP_ARCHS)" >&2
      fi
    done
  fi
else
  echo "Warning: no local mihomo binary found to bundle into Contents/Helpers/mihomo" >&2
fi

cat > "$CONTENTS_DIR/Info.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleExecutable</key>
    <string>RouteGuard</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.routeguard.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>RouteGuard</string>
    <key>CFBundleDisplayName</key>
    <string>RouteGuard</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${APP_BUILD}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsLocalNetworking</key>
        <true/>
    </dict>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSHumanReadableCopyright</key>
    <string>Copyright © 2026 RouteGuard. All rights reserved.</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

plutil -lint "$CONTENTS_DIR/Info.plist" >/dev/null

SIGN_ARGS=(--force --sign "$CODESIGN_IDENTITY")
ENTITLEMENTS_ARGS=()
if [[ "$CODESIGN_IDENTITY" != "-" ]]; then
  SIGN_ARGS+=(--options runtime --timestamp)
  if [[ -f "$ROOT_DIR/packaging/RouteGuard.entitlements" ]]; then
    ENTITLEMENTS_ARGS+=(--entitlements "$ROOT_DIR/packaging/RouteGuard.entitlements")
  fi
fi

echo "==> Signing helpers inside-out (identity=${CODESIGN_IDENTITY})..."
codesign "${SIGN_ARGS[@]}" "$CONTENTS_DIR/Helpers/EgressProbe"
codesign "${SIGN_ARGS[@]}" "$CONTENTS_DIR/Helpers/RouteGuardDaemon"
if [[ -f "$CONTENTS_DIR/Helpers/mihomo" ]]; then
  codesign "${SIGN_ARGS[@]}" "$CONTENTS_DIR/Helpers/mihomo"
fi

echo "==> Signing RouteGuard.app..."
codesign "${SIGN_ARGS[@]}" ${ENTITLEMENTS_ARGS[@]+"${ENTITLEMENTS_ARGS[@]}"} "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"

echo "==> Done: $APP_DIR"
