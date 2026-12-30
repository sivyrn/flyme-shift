#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="Flyme Shift.app"
APP_DIR="${ROOT_DIR}/${APP_NAME}"
BIN_PATH="${ROOT_DIR}/target/release/flyme-shift"

echo "==> Building release binary..."
(cd "${ROOT_DIR}" && cargo build --release)

VERSION="$(awk -F'"' '/^version[[:space:]]*=/{print $2; exit}' "${ROOT_DIR}/Cargo.toml")"

echo "==> Assembling ${APP_NAME} (v${VERSION})..."
rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

cp "${BIN_PATH}" "${APP_DIR}/Contents/MacOS/flyme-shift"
chmod +x "${APP_DIR}/Contents/MacOS/flyme-shift"
cp "${ROOT_DIR}/packaging/macos/Info.plist" "${APP_DIR}/Contents/Info.plist"
if [ -n "${VERSION}" ] && [ -x /usr/libexec/PlistBuddy ]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${VERSION}" "${APP_DIR}/Contents/Info.plist"
fi
cp "${ROOT_DIR}/packaging/macos/AppIcon.icns" "${APP_DIR}/Contents/Resources/AppIcon.icns"

if command -v codesign >/dev/null 2>&1; then
  echo "==> Applying ad-hoc codesign..."
  codesign --force --deep --sign - "${APP_DIR}"
fi

echo "==> Done: ${APP_DIR}"
