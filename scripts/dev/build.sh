#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=env.sh
source "$REPO_ROOT/scripts/dev/env.sh"

FLAVOR="${1:-Net}"
CONFIG="${2:-Debug}"
TARGET="${3:-dotnetbuild}"
SIDE_BY_SIDE="${4:-true}"
DONATION_MODE="${5:-None}"
ALL_ABIS="${6:-${ANDROID_ALL_ABIS:-false}}"

cd "$REPO_ROOT"
MAKE_ARGS=(
    "Flavor=$FLAVOR"
    "Configuration=$CONFIG"
    "DonationMode=$DONATION_MODE"
    "ModernSideBySide=$SIDE_BY_SIDE"
    "AndroidAllAbis=$ALL_ABIS"
)
if [[ -n "${KeyStore:-}" ]]; then
    MAKE_ARGS+=("KeyStore=$KeyStore")
fi
if [[ -n "${MODERN_VERSION_CODE:-}" ]]; then
    MAKE_ARGS+=("ModernVersionCode=$MODERN_VERSION_CODE")
fi
if [[ -n "${MODERN_VERSION_NAME:-}" ]]; then
    MAKE_ARGS+=("ModernVersionName=$MODERN_VERSION_NAME")
fi

make "$TARGET" "${MAKE_ARGS[@]}"
