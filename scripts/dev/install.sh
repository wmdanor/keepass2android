#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=env.sh
source "$REPO_ROOT/scripts/dev/env.sh"

CFG_DIR="${KP2A_MODERN_CONFIG_DIR:-$HOME/.config/kp2a-modern}"
ENV_FILE="$CFG_DIR/keystore.env"
DIST_DIR="$REPO_ROOT/dist"
PUBLISH_DIR="$REPO_ROOT/src/keepass2android-app/bin/Release/net9.0-android/publish"

MODE="net"
BUILD_ONLY="false"
ALL_ABIS="${ANDROID_ALL_ABIS:-false}"
DEVICE=""

usage() {
    cat <<'EOF'
Usage: scripts/dev/install.sh [options]

Builds signed personal Release APKs (io.github.wmdanor.keepasswm / io.github.wmdanor.keepasswm_nonet)
and installs them onto an attached Android device via ADB.

Options:
  --net            Build Standard full-featured edition (Net, default)
  --offline        Build Zero-Internet Offline edition (NoNet)
  --nonet          Alias for --offline
  --both           Build both Standard and Offline editions
  --all-abis       Build 4-ABI universal APK instead of arm64-only
  --build-only     Build APK(s) into dist/ without running adb install
  --device <id>    Target specific ADB device serial
  -h, --help       Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --net)
            MODE="net"
            shift
            ;;
        --offline|--nonet)
            MODE="offline"
            shift
            ;;
        --both)
            MODE="both"
            shift
            ;;
        --all-abis)
            ALL_ABIS="true"
            shift
            ;;
        --build-only)
            BUILD_ONLY="true"
            shift
            ;;
        --device)
            if [[ $# -lt 2 ]]; then
                echo "Error: --device requires a serial argument." >&2
                exit 1
            fi
            DEVICE="$2"
            shift 2
            ;;
        --device=*)
            DEVICE="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

echo "==> Ensuring persistent personal signing keystore..."
bash "$REPO_ROOT/scripts/dev/keystore.sh" ensure

# shellcheck disable=SC1090
source "$ENV_FILE"
export KeyStore="$KEYSTORE_PATH"
export MyAndroidSigningStorePass="$KEYSTORE_PASS"
export MyAndroidSigningKeyPass="$KEYSTORE_PASS"

mkdir -p "$DIST_DIR"

if [[ -z "${MODERN_VERSION_NAME:-}" ]]; then
    SHORT_SHA="$(git -C "$REPO_ROOT" rev-parse --short=7 HEAD 2>/dev/null || echo dev)"
    export MODERN_VERSION_NAME="1.17-wm.local+${SHORT_SHA}"
fi

ABI_TAG="arm64"
if [[ "$ALL_ABIS" == "true" ]]; then
    ABI_TAG="universal"
fi

FLAVORS=()
case "$MODE" in
    net) FLAVORS=("Net") ;;
    offline) FLAVORS=("NoNet") ;;
    both) FLAVORS=("Net" "NoNet") ;;
esac

BUILT_APKS=()

for flavor in "${FLAVORS[@]}"; do
    if [[ "$flavor" == "NoNet" ]]; then
        src_apk="$PUBLISH_DIR/io.github.wmdanor.keepasswm_nonet-Signed.apk"
        dest_apk="$DIST_DIR/keepasswm-offline-${ABI_TAG}.apk"
    else
        src_apk="$PUBLISH_DIR/io.github.wmdanor.keepasswm-Signed.apk"
        dest_apk="$DIST_DIR/keepasswm-${ABI_TAG}.apk"
    fi

    echo "==> Building signed Release APK ($flavor, arm64-default, side-by-side, no Play/donate bloat)..."
    bash "$REPO_ROOT/scripts/dev/build.sh" "$flavor" Release apk true None "$ALL_ABIS"

    if [[ ! -f "$src_apk" ]]; then
        echo "Error: expected signed APK not found at $src_apk" >&2
        exit 1
    fi

    cp -f "$src_apk" "$dest_apk"
    BUILT_APKS+=("$dest_apk")
    ls -lh "$dest_apk"
done

APKSIGNER="$(ls -1 "$ANDROID_SDK_ROOT/build-tools/"*/apksigner 2>/dev/null | sort -V | tail -n 1 || true)"
if [[ -n "$APKSIGNER" ]]; then
    for apk in "${BUILT_APKS[@]}"; do
        echo "==> Verifying signature: $(basename "$apk")"
        "$APKSIGNER" verify -v --print-certs "$apk" 2>/dev/null | grep -E '^(Verifies|Verified using v[123]|Signer #1 certificate (DN|SHA-256))' || true
    done
fi

if [[ "$BUILD_ONLY" == "true" ]]; then
    echo "==> Build complete (--build-only). APK(s) ready in $DIST_DIR:"
    printf '  %s\n' "${BUILT_APKS[@]}"
    exit 0
fi

if ! command -v adb >/dev/null 2>&1; then
    echo "adb not found in PATH. Transfer the APK to your phone or run from a machine with adb:"
    for apk in "${BUILT_APKS[@]}"; do
        echo "  adb install -r \"$apk\""
    done
    exit 0
fi

if [[ -n "$DEVICE" ]]; then
    for apk in "${BUILT_APKS[@]}"; do
        echo "==> Installing $(basename "$apk") to device $DEVICE..."
        adb -s "$DEVICE" install -r "$apk"
    done
    exit 0
fi

mapfile -t CONNECTED_DEVICES < <(adb devices | awk 'NR>1 && $2=="device" {print $1}')
if [[ "${#CONNECTED_DEVICES[@]}" -eq 0 ]]; then
    echo "No authorized ADB devices detected. Connect your phone via USB/Wireless ADB and run:"
    for apk in "${BUILT_APKS[@]}"; do
        echo "  adb install -r \"$apk\""
    done
    exit 0
elif [[ "${#CONNECTED_DEVICES[@]}" -gt 1 ]]; then
    echo "Multiple ADB devices connected (${CONNECTED_DEVICES[*]}). Re-run with --device <serial>." >&2
    exit 1
fi

TARGET_DEV="${CONNECTED_DEVICES[0]}"
for apk in "${BUILT_APKS[@]}"; do
    echo "==> Installing $(basename "$apk") to device $TARGET_DEV..."
    adb -s "$TARGET_DEV" install -r "$apk"
done
