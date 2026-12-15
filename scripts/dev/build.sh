#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=env.sh
source "$REPO_ROOT/scripts/dev/env.sh"

FLAVOR="${1:-NoNet}"
CONFIG="${2:-Debug}"
TARGET="${3:-dotnetbuild}"
SIDE_BY_SIDE="${4:-false}"
DONATION_MODE="${5:-Web}"

cd "$REPO_ROOT"
make "$TARGET" \
    Flavor="$FLAVOR" \
    Configuration="$CONFIG" \
    DonationMode="$DONATION_MODE" \
    ModernSideBySide="$SIDE_BY_SIDE"
