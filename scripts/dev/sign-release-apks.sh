#!/usr/bin/env bash
# Signs the APKs of one CI build with the KeePassWM key. Used by .github/workflows/modern-ui-sign.yml.
#
# The APKs can come from pull request code, so they are only read here, never run.
set -euo pipefail

if [[ $# -ne 3 ]]; then
    cat >&2 <<'USAGE'
Usage: scripts/dev/sign-release-apks.sh <input-dir> <output-dir> <build-number>

Reads net.apk and nonet.apk from <input-dir> and writes signed copies to <output-dir>.
Needs PERSONAL_KEYSTORE_BASE64, PERSONAL_KEYSTORE_PASS and optionally PERSONAL_KEY_PASS.
USAGE
    exit 2
fi

IN_DIR="$1"
OUT_DIR="$2"
BUILD_NUM="$3"
KEY_ALIAS="kp2a"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPECTED_CERT="$(<"$SCRIPT_DIR/signing-cert.sha256")"

die() {
    echo "::error::$1" >&2
    exit 1
}

[[ "$BUILD_NUM" =~ ^[0-9]+$ ]] || die "Invalid build number."
[[ -n "${PERSONAL_KEYSTORE_BASE64:-}" && -n "${PERSONAL_KEYSTORE_PASS:-}" ]] ||
    die "The release environment has no signing key. Run scripts/dev/keystore.sh sync-github."
export PERSONAL_KEYSTORE_PASS
export PERSONAL_KEY_PASS="${PERSONAL_KEY_PASS:-$PERSONAL_KEYSTORE_PASS}"

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/usr/local/lib/android/sdk}}"
BUILD_TOOLS="$(find "$SDK_ROOT/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
[[ -x "$BUILD_TOOLS/apksigner" && -x "$BUILD_TOOLS/aapt2" ]] || die "No Android build tools found in $SDK_ROOT."

# Check everything before the key is written to disk.
VERSION_NAME=""
VERSION_CODE=""
check_apk() {
    local apk="$1" package="$2" badging pattern
    [[ -f "$apk" && ! -L "$apk" ]] || die "$apk is missing."
    badging="$("$BUILD_TOOLS/aapt2" dump badging "$apk")"
    pattern="^package: name='${package//./\\.}' versionCode='([0-9]+)' versionName='([0-9]+\.[0-9]+-wm\.${BUILD_NUM}\+[0-9a-f]{7})' "
    [[ "$badging" =~ $pattern ]] || die "$apk is not build $BUILD_NUM of $package."
    if [[ -n "$VERSION_NAME" && "$VERSION_CODE $VERSION_NAME" != "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}" ]]; then
        die "The two APKs have different versions."
    fi
    VERSION_CODE="${BASH_REMATCH[1]}"
    VERSION_NAME="${BASH_REMATCH[2]}"
    # A debuggable build would let anyone with ADB access read the app's data.
    if grep -q '^application-debuggable' <<<"$badging"; then
        die "$apk is debuggable."
    fi
}
check_apk "$IN_DIR/net.apk" io.github.wmdanor.keepasswm
check_apk "$IN_DIR/nonet.apk" io.github.wmdanor.keepasswm_nonet

umask 077
KEY_DIR="$(mktemp -d)"
trap 'rm -rf "$KEY_DIR"' EXIT
base64 -d <<<"$PERSONAL_KEYSTORE_BASE64" >"$KEY_DIR/personal.keystore"

mkdir -p "$OUT_DIR"
for name in net nonet; do
    # apksigner replaces the signature of the build job, which used a throwaway debug key.
    "$BUILD_TOOLS/apksigner" sign \
        --ks "$KEY_DIR/personal.keystore" \
        --ks-key-alias "$KEY_ALIAS" \
        --ks-pass env:PERSONAL_KEYSTORE_PASS \
        --key-pass env:PERSONAL_KEY_PASS \
        --v4-signing-enabled false \
        --out "$OUT_DIR/$name.apk" \
        "$IN_DIR/$name.apk"
    # Android only installs an update signed with the key of the installed app, so any other key must fail.
    certs="$("$BUILD_TOOLS/apksigner" verify --print-certs "$OUT_DIR/$name.apk" 2>/dev/null |
        sed -n 's/^.*certificate SHA-256 digest: //p')"
    [[ "$certs" == "$EXPECTED_CERT" ]] || die "$name.apk is not signed with the KeePassWM key."
done

echo "Signed $VERSION_NAME (build $VERSION_CODE)."
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
        echo "version_name=$VERSION_NAME"
        echo "version_code=$VERSION_CODE"
        echo "release_ver=${VERSION_NAME%+*}"
    } >>"$GITHUB_OUTPUT"
fi
