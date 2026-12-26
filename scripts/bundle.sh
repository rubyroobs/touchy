#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

APP_NAME="touchy"
ASKPASS_NAME="touchy-askpass"
PINENTRY_NAME="touchy-pinentry"
BUNDLE_ID="sh.ruby.touchy"

if [[ -z "${VERSION:-}" ]]; then
    GIT_TAG="$(git describe --tags --match 'v[0-9]*' --abbrev=0 2>/dev/null || true)"
    if [[ -n "${GIT_TAG}" ]]; then
        VERSION="${GIT_TAG#v}"
    else
        VERSION="0.0.0"
    fi
fi
BUILD_NUMBER="${BUILD_NUMBER:-1}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
REQUIRE_RELEASE_SIGNATURE="${REQUIRE_RELEASE_SIGNATURE:-0}"

if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
    echo "Error: invalid VERSION value '${VERSION}'." >&2
    exit 1
fi
SHORT_VERSION="${VERSION%%-*}"
if [[ ! "${BUILD_NUMBER}" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
    echo "Error: invalid BUILD_NUMBER value '${BUILD_NUMBER}'." >&2
    exit 1
fi

if [[ "${REQUIRE_RELEASE_SIGNATURE}" == "1" ]]; then
    if [[ -z "${SIGN_IDENTITY}" || "${SIGN_IDENTITY}" == "-" ]]; then
        echo "Error: REQUIRE_RELEASE_SIGNATURE=1 requires a non-empty, non-ad-hoc SIGN_IDENTITY." >&2
        exit 1
    fi
fi

if [[ $# -gt 0 ]]; then
    echo "Usage: $0" >&2
    exit 1
fi

APP_DIR="${ROOT_DIR}/build/${APP_NAME}.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
EXECUTABLE_PATH="${MACOS_DIR}/${APP_NAME}"
ASKPASS_EXECUTABLE_PATH="${MACOS_DIR}/${ASKPASS_NAME}"
PINENTRY_EXECUTABLE_PATH="${MACOS_DIR}/${PINENTRY_NAME}"
INFO_PLIST_PATH="${CONTENTS_DIR}/Info.plist"

rm -rf "${APP_DIR}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

BUILD_ARGS=(-c release --arch arm64 -Xlinker -dead_strip)
if [[ -n "${SWIFT_PM_FLAGS:-}" ]]; then
    set -f
    read -r -a EXTRA_PM_ARGS <<< "${SWIFT_PM_FLAGS}"
    set +f
    if [[ ${#EXTRA_PM_ARGS[@]} -gt 0 ]]; then
        BUILD_ARGS+=("${EXTRA_PM_ARGS[@]}")
    fi
fi

swift build "${BUILD_ARGS[@]}"
BIN_DIR="$(swift build "${BUILD_ARGS[@]}" --show-bin-path)"

cp "${BIN_DIR}/${APP_NAME}" "${EXECUTABLE_PATH}"
chmod +x "${EXECUTABLE_PATH}"

if [[ ! -f "${BIN_DIR}/${ASKPASS_NAME}" ]]; then
    echo "Error: ${ASKPASS_NAME} binary missing from ${BIN_DIR}." >&2
    exit 1
fi
cp "${BIN_DIR}/${ASKPASS_NAME}" "${ASKPASS_EXECUTABLE_PATH}"
chmod +x "${ASKPASS_EXECUTABLE_PATH}"

if [[ ! -f "${BIN_DIR}/${PINENTRY_NAME}" ]]; then
    echo "Error: ${PINENTRY_NAME} binary missing from ${BIN_DIR}." >&2
    exit 1
fi
cp "${BIN_DIR}/${PINENTRY_NAME}" "${PINENTRY_EXECUTABLE_PATH}"
chmod +x "${PINENTRY_EXECUTABLE_PATH}"

strip -x "${EXECUTABLE_PATH}" "${ASKPASS_EXECUTABLE_PATH}" "${PINENTRY_EXECUTABLE_PATH}"

cat <<EOF > "${INFO_PLIST_PATH}"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>touchy</string>
	<key>CFBundleExecutable</key>
	<string>touchy</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>sh.ruby.touchy</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>touchy</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>${SHORT_VERSION}</string>
	<key>CFBundleVersion</key>
	<string>${BUILD_NUMBER}</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>LSUIElement</key>
	<true/>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
EOF

if [[ ! -f "${ROOT_DIR}/Resources/AppIcon.icns" ]]; then
    echo "Error: Resources/AppIcon.icns is missing." >&2
    exit 1
fi
cp "${ROOT_DIR}/Resources/AppIcon.icns" "${RESOURCES_DIR}/AppIcon.icns"
cp "${ROOT_DIR}/Sources/touchy/Resources/"{TwinFrames,Prompt}.png "${RESOURCES_DIR}/"

DEFAULT_CONFIG_TOML="${ROOT_DIR}/Sources/TouchyCore/Resources/default-config.toml"
if [[ ! -f "${DEFAULT_CONFIG_TOML}" ]]; then
    echo "Error: Sources/TouchyCore/Resources/default-config.toml is missing." >&2
    exit 1
fi
cp "${DEFAULT_CONFIG_TOML}" "${RESOURCES_DIR}/default-config.toml"

STRINGS_CATALOG="${ROOT_DIR}/Sources/TouchyCore/Resources/Localizable.xcstrings"
if [[ -f "${STRINGS_CATALOG}" ]]; then
    xcrun xcstringstool compile \
        "${STRINGS_CATALOG}" \
        --output-directory "${RESOURCES_DIR}"
fi

plutil -lint "${INFO_PLIST_PATH}"

xattr -cr "${APP_DIR}"

CODESIGN_ARGS=(--force --options runtime --sign "${SIGN_IDENTITY}")
if [[ "${SIGN_IDENTITY}" != "-" ]]; then
    CODESIGN_ARGS+=(--timestamp)
fi

codesign "${CODESIGN_ARGS[@]}" --identifier "${BUNDLE_ID}.${ASKPASS_NAME}" "${ASKPASS_EXECUTABLE_PATH}"
codesign "${CODESIGN_ARGS[@]}" --identifier "${BUNDLE_ID}.${PINENTRY_NAME}" "${PINENTRY_EXECUTABLE_PATH}"
codesign "${CODESIGN_ARGS[@]}" "${APP_DIR}"

codesign --verify --deep --strict "${APP_DIR}"

for bin in "${EXECUTABLE_PATH}" "${ASKPASS_EXECUTABLE_PATH}" "${PINENTRY_EXECUTABLE_PATH}"; do
    ARCHS="$(lipo -archs "${bin}")"
    if [[ "${ARCHS}" != "arm64" ]]; then
        echo "Error: expected arm64 binary at ${bin}, got '${ARCHS}'." >&2
        exit 1
    fi
done

ASKPASS_CODESIGN="$(codesign -dvv "${ASKPASS_EXECUTABLE_PATH}" 2>&1)"
grep -Fqx "Identifier=${BUNDLE_ID}.${ASKPASS_NAME}" <<< "${ASKPASS_CODESIGN}"

PINENTRY_CODESIGN="$(codesign -dvv "${PINENTRY_EXECUTABLE_PATH}" 2>&1)"
grep -Fqx "Identifier=${BUNDLE_ID}.${PINENTRY_NAME}" <<< "${PINENTRY_CODESIGN}"
