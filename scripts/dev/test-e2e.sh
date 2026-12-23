#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=env.sh
source "$REPO_ROOT/scripts/dev/env.sh"

FLAVOR="Net"
ABI="android-x64"
APK_PATH=""
SERIAL=""
ARTIFACTS_DIR="$REPO_ROOT/e2e-artifacts"
BUILD_ONLY="false"
SKIP_INSTALL="false"
ALLOW_DEVICE_DATA_LOSS="false"
TMP_KEYSTORE_DIR=""

cleanup() {
    if [[ -n "${TMP_KEYSTORE_DIR:-}" && -d "$TMP_KEYSTORE_DIR" ]]; then
        rm -rf "$TMP_KEYSTORE_DIR"
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: scripts/dev/test-e2e.sh [options]

Builds a signed KeePassWM APK (default: Net flavor, android-x64 for Android
emulator, signed with an ephemeral keystore unless KeyStore is set) and runs
the black-box Android UI E2E suite in tests/e2e/run_e2e.py via ADB.

Options:
  --flavor <Net|NoNet>     App flavor to build/test (default: Net)
  --abi <rid>              .NET Android RID (default: android-x64; use android-arm64 for arm64 devices)
  --apk <path>             Use an already-built APK instead of building
  --serial <adb-serial>    Target ADB device/emulator serial
  --artifacts-dir <dir>    Directory for screenshots, XML dumps, and logcat (default: ./e2e-artifacts)
  --build-only             Build the target APK into dist/ and exit without running ADB tests
  --skip-install           Skip `adb install` and test an already-installed APK
  --allow-device-data-loss Allow destructive E2E tests (pm clear / install) on a non-emulator
                           device. WARNING: erases all KeePassWM app data on that device.
  -h, --help               Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --flavor)
            FLAVOR="$2"
            shift 2
            ;;
        --abi)
            ABI="$2"
            shift 2
            ;;
        --apk)
            APK_PATH="$2"
            shift 2
            ;;
        --serial)
            SERIAL="$2"
            shift 2
            ;;
        --artifacts-dir)
            ARTIFACTS_DIR="$2"
            shift 2
            ;;
        --build-only)
            BUILD_ONLY="true"
            shift
            ;;
        --skip-install)
            SKIP_INSTALL="true"
            shift
            ;;
        --allow-device-data-loss)
            ALLOW_DEVICE_DATA_LOSS="true"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$FLAVOR" in
    Net)
        PACKAGE_ID="io.github.wmdanor.keepasswm"
        APK_PREFIX="keepasswm-e2e"
        ;;
    NoNet)
        PACKAGE_ID="io.github.wmdanor.keepasswm_nonet"
        APK_PREFIX="keepasswm-offline-e2e"
        ;;
    *)
        echo "Error: --flavor must be Net or NoNet (got '$FLAVOR')." >&2
        exit 2
        ;;
esac

build_e2e_apk() {
    cd "$REPO_ROOT"

    if [[ -z "${KeyStore:-}" ]]; then
        TMP_KEYSTORE_DIR="$(mktemp -d)"
        local eph_pass
        eph_pass="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
        export EPH_PASS="$eph_pass"
        keytool -genkeypair \
            -storetype PKCS12 \
            -keystore "$TMP_KEYSTORE_DIR/e2e-ephemeral.keystore" \
            -alias kp2a \
            -keyalg RSA \
            -keysize 2048 \
            -validity 30 \
            -dname "CN=KeePassWM E2E Ephemeral, O=Test, C=US" \
            -storepass:env EPH_PASS \
            -keypass:env EPH_PASS >/dev/null 2>&1
        chmod 600 "$TMP_KEYSTORE_DIR/e2e-ephemeral.keystore"
        export KeyStore="$TMP_KEYSTORE_DIR/e2e-ephemeral.keystore"
        export MyAndroidSigningStorePass="$eph_pass"
        export MyAndroidSigningKeyPass="$eph_pass"
        unset EPH_PASS
    fi

    local short_sha
    short_sha="$(git rev-parse --short=7 HEAD 2>/dev/null || echo dev)"
    local version_code="${MODERN_VERSION_CODE:-25800}"
    local version_name="${MODERN_VERSION_NAME:-1.17-wm.e2e+${short_sha}}"

    echo "==> Preparing manifest, native (argon2), Java deps, and NuGet restore ($FLAVOR)..."
    make manifestlink native java nuget \
        Flavor="$FLAVOR" \
        Configuration=Release \
        DonationMode=None \
        ModernSideBySide=true \
        AndroidAllAbis=false

    echo "==> Publishing signed $FLAVOR Release APK for $ABI..."
    dotnet publish src/keepass2android-app/keepass2android-app.csproj \
        -p:AndroidSdkDirectory="$ANDROID_SDK_ROOT" \
        -t:SignAndroidPackage \
        -p:Configuration=Release \
        -p:Flavor="$FLAVOR" \
        -p:DonationMode=None \
        -p:ModernSideBySide=true \
        -p:AndroidAllAbis=false \
        -p:RuntimeIdentifier="$ABI" \
        -p:AndroidPackageFormat=apk \
        -p:ModernVersionCode="$version_code" \
        -p:ModernVersionName="$version_name" \
        -p:AndroidKeyStore=True \
        -p:AndroidSigningKeyStore="$KeyStore" \
        -p:AndroidSigningStorePass=env:MyAndroidSigningStorePass \
        -p:AndroidSigningKeyPass=env:MyAndroidSigningKeyPass \
        -p:AndroidSigningKeyAlias=kp2a \
        -p:Platform=AnyCPU \
        -m

    local built_apk=""
    for candidate in \
        "$REPO_ROOT/src/keepass2android-app/bin/Release/net9.0-android/${ABI}/publish/${PACKAGE_ID}-Signed.apk" \
        "$REPO_ROOT/src/keepass2android-app/bin/Release/net9.0-android/${ABI}/${PACKAGE_ID}-Signed.apk" \
        "$REPO_ROOT/src/keepass2android-app/bin/Release/net9.0-android/publish/${PACKAGE_ID}-Signed.apk"; do
        if [[ -f "$candidate" ]]; then
            built_apk="$candidate"
            break
        fi
    done

    if [[ -z "$built_apk" ]]; then
        echo "Error: signed APK (${PACKAGE_ID}-Signed.apk) not found under src/keepass2android-app/bin/Release/net9.0-android/" >&2
        find "$REPO_ROOT/src/keepass2android-app/bin/Release/net9.0-android" -maxdepth 4 -name '*.apk' -ls >&2 || true
        exit 1
    fi

    mkdir -p "$REPO_ROOT/dist"
    local dest_apk="$REPO_ROOT/dist/${APK_PREFIX}-${ABI#android-}.apk"
    cp -f "$built_apk" "$dest_apk"
    ls -lh "$dest_apk"
    APK_PATH="$dest_apk"
}

if [[ "$SKIP_INSTALL" != "true" && -z "$APK_PATH" ]]; then
    build_e2e_apk
fi

if [[ "$BUILD_ONLY" == "true" ]]; then
    echo "==> E2E APK ready (--build-only): $APK_PATH"
    exit 0
fi

PYTHON_BIN="${E2E_PYTHON:-python3}"

echo "==> Running offline E2E harness unit tests..."
"$PYTHON_BIN" -m unittest discover -s "$REPO_ROOT/tests/e2e" -p 'test_*.py' -v

echo "==> Running Android black-box E2E suite (package=$PACKAGE_ID)..."
CMD=(
    "$PYTHON_BIN" "$REPO_ROOT/tests/e2e/run_e2e.py"
    --package "$PACKAGE_ID"
    --fixture "$REPO_ROOT/tests/e2e/fixtures/e2e_test_vault.kdbx"
    --artifacts-dir "$ARTIFACTS_DIR"
)
if [[ -n "$APK_PATH" ]]; then
    CMD+=(--apk "$APK_PATH")
fi
if [[ -n "$SERIAL" ]]; then
    CMD+=(--serial "$SERIAL")
fi
if [[ "$SKIP_INSTALL" == "true" ]]; then
    CMD+=(--skip-install)
fi
if [[ "$ALLOW_DEVICE_DATA_LOSS" == "true" ]]; then
    CMD+=(--allow-device-data-loss)
fi

"${CMD[@]}"
