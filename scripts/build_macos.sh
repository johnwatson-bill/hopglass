#!/usr/bin/env bash
set -euo pipefail

VERSION="2.5.1"
BUILD_DATE="$(date -u +%Y-%m-%d)"
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
APP_DIR="$DIST_DIR/HopGlass.app"
DMG_NAME="HopGlass-${VERSION}-macos-universal.dmg"
DMG_PATH="$DIST_DIR/$DMG_NAME"
ICON_SRC="$ROOT_DIR/winres/icon.png"

mkdir -p "$DIST_DIR"

echo "=== 1. Ensure App Icon PNG ==="
if [[ ! -f "$ICON_SRC" ]]; then
  (cd "$ROOT_DIR" && go run ./scripts/gen_icon.go)
fi

echo "=== 2. Compile Universal Binary (arm64 + amd64) v${VERSION} (${GIT_COMMIT}, ${BUILD_DATE}) ==="
LDFLAGS="-s -w -X main.Version=${VERSION} -X main.BuildDate=${BUILD_DATE} -X main.GitCommit=${GIT_COMMIT}"

(
  cd "$ROOT_DIR"
  CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CGO_CFLAGS="-arch arm64" CGO_LDFLAGS="-arch arm64" go build -trimpath -ldflags="$LDFLAGS" -o "$DIST_DIR/HopGlass-arm64" ./cmd/hopglass
  CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 CGO_CFLAGS="-arch x86_64" CGO_LDFLAGS="-arch x86_64" go build -trimpath -ldflags="$LDFLAGS" -o "$DIST_DIR/HopGlass-amd64" ./cmd/hopglass
)

lipo -create -output "$DIST_DIR/HopGlass-universal" "$DIST_DIR/HopGlass-arm64" "$DIST_DIR/HopGlass-amd64"
rm -f "$DIST_DIR/HopGlass-arm64" "$DIST_DIR/HopGlass-amd64"

echo "=== 3. Assemble HopGlass.app Bundle ==="
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$DIST_DIR/HopGlass-universal" "$APP_DIR/Contents/MacOS/HopGlass"
chmod +x "$APP_DIR/Contents/MacOS/HopGlass"
rm -f "$DIST_DIR/HopGlass-universal"

cp "$ROOT_DIR/macos/Info.plist" "$APP_DIR/Contents/Info.plist"
if [[ -x /usr/libexec/PlistBuddy ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${VERSION}" "$APP_DIR/Contents/Info.plist"
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${VERSION}" "$APP_DIR/Contents/Info.plist"
else
  sed -E "s|<string>[0-9]+\.[0-9]+\.[0-9]+</string>|<string>${VERSION}</string>|g" \
    "$ROOT_DIR/macos/Info.plist" > "$APP_DIR/Contents/Info.plist"
fi

if command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1 && [[ -f "$ICON_SRC" ]]; then
  ICONSET="$DIST_DIR/AppIcon.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"
  sips -z 16 16     "$ICON_SRC" --out "$ICONSET/icon_16x16.png"      >/dev/null
  sips -z 32 32     "$ICON_SRC" --out "$ICONSET/icon_16x16@2x.png"   >/dev/null
  sips -z 32 32     "$ICON_SRC" --out "$ICONSET/icon_32x32.png"      >/dev/null
  sips -z 64 64     "$ICON_SRC" --out "$ICONSET/icon_32x32@2x.png"   >/dev/null
  sips -z 128 128   "$ICON_SRC" --out "$ICONSET/icon_128x128.png"    >/dev/null
  sips -z 256 256   "$ICON_SRC" --out "$ICONSET/icon_128x128@2x.png" >/dev/null
  sips -z 256 256   "$ICON_SRC" --out "$ICONSET/icon_256x256.png"    >/dev/null
  sips -z 512 512   "$ICON_SRC" --out "$ICONSET/icon_256x256@2x.png" >/dev/null
  sips -z 512 512   "$ICON_SRC" --out "$ICONSET/icon_512x512.png"    >/dev/null
  sips -z 1024 1024 "$ICON_SRC" --out "$ICONSET/icon_512x512@2x.png" >/dev/null
  iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"
  rm -rf "$ICONSET"
fi

# Ad-hoc codesign so macOS TCC (Location/Bluetooth permissions) can bind to the bundle cleanly
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - --identifier info.pcheck.hopglass "$APP_DIR" || true
fi

echo "=== 4. Create Universal DMG ($DMG_NAME) ==="
STAGE_DIR="$DIST_DIR/dmg-stage"
rm -rf "$STAGE_DIR" "$DMG_PATH"
mkdir -p "$STAGE_DIR"
cp -R "$APP_DIR" "$STAGE_DIR/HopGlass.app"
ln -s /Applications "$STAGE_DIR/Applications"
hdiutil create -volname "HopGlass ${VERSION}" -srcfolder "$STAGE_DIR" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$STAGE_DIR"

SHA256="$(shasum -a 256 "$DMG_PATH" | awk '{print $1}')"
echo "Built:   $DMG_PATH"
echo "SHA-256: $SHA256"

echo "=== 5. Update server-templates/latest.json (darwin_universal section, UTF-8 safe) ==="
if command -v python3 >/dev/null 2>&1; then
  python3 - "$ROOT_DIR/server-templates/latest.json" "$VERSION" "$BUILD_DATE" "$DMG_NAME" "$SHA256" <<'PY'
import json, sys
path, version, rel_date, dmg_name, sha = sys.argv[1:6]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
data["version"] = version
data["release_date"] = rel_date
platforms = data.setdefault("platforms", {})
platforms["darwin_universal"] = {
    "download_url": f"https://update.pcheck.info/hopglass/{dmg_name}",
    "sha256": sha,
    "filename": dmg_name,
}
with open(path, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY
  echo "Updated server-templates/latest.json cleanly"
fi
