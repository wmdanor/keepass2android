#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=env.sh
source "$REPO_ROOT/scripts/dev/env.sh"

CFG_DIR="${KP2A_MODERN_CONFIG_DIR:-$HOME/.config/kp2a-modern}"
KEYSTORE_PATH="$CFG_DIR/personal.keystore"
ENV_FILE="$CFG_DIR/keystore.env"
KEY_ALIAS="kp2a"

usage() {
    cat <<'EOF'
Usage: scripts/dev/keystore.sh <command> [args]

Commands:
  ensure                 Create ~/.config/kp2a-modern/personal.keystore if missing and print SHA-256 fingerprint
  status                 Print existing keystore path and SHA-256 signing certificate fingerprint
  sync-github [repo]     Upload personal signing keystore as encrypted GitHub Actions secrets
EOF
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required command '$1' not found in PATH." >&2
        exit 1
    fi
}

print_fingerprint() {
    echo "Keystore: $KEYSTORE_PATH"
    KEYSTORE_PASS="$KEYSTORE_PASS" keytool -list -v \
        -keystore "$KEYSTORE_PATH" \
        -alias "$KEY_ALIAS" \
        -storepass:env KEYSTORE_PASS 2>/dev/null \
        | grep -E '^\s*(Owner:|SHA256:)' || true
}

load_existing() {
    if [[ ! -f "$KEYSTORE_PATH" || ! -f "$ENV_FILE" ]]; then
        echo "Error: keystore not initialized yet. Run '$0 ensure' first." >&2
        exit 1
    fi
    chmod 600 "$KEYSTORE_PATH" "$ENV_FILE"
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    if [[ -z "${KEYSTORE_PASS:-}" ]]; then
        echo "Error: KEYSTORE_PASS missing in $ENV_FILE." >&2
        exit 1
    fi
}

ensure_keystore() {
    require_cmd keytool
    mkdir -p "$CFG_DIR"
    chmod 700 "$CFG_DIR"

    if [[ -f "$KEYSTORE_PATH" && -f "$ENV_FILE" ]]; then
        load_existing
        print_fingerprint
        return 0
    fi

    if [[ -f "$KEYSTORE_PATH" && ! -f "$ENV_FILE" ]]; then
        echo "Error: $KEYSTORE_PATH exists without $ENV_FILE; refusing to overwrite existing signing key." >&2
        exit 1
    fi

    if command -v python3 >/dev/null 2>&1; then
        KEYSTORE_PASS="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
    elif command -v openssl >/dev/null 2>&1; then
        KEYSTORE_PASS="$(openssl rand -hex 16)"
    else
        echo "Error: python3 or openssl is required to generate a random keystore password." >&2
        exit 1
    fi

    umask 077
    export KEYSTORE_PASS
    keytool -genkeypair \
        -storetype PKCS12 \
        -keystore "$KEYSTORE_PATH" \
        -alias "$KEY_ALIAS" \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -dname "CN=KeePassWM Personal, O=Personal, C=US" \
        -storepass:env KEYSTORE_PASS \
        -keypass:env KEYSTORE_PASS >/dev/null 2>&1

    {
        printf 'KEYSTORE_PATH=%q\n' "$KEYSTORE_PATH"
        printf 'KEYSTORE_PASS=%q\n' "$KEYSTORE_PASS"
    } > "$ENV_FILE"
    chmod 600 "$KEYSTORE_PATH" "$ENV_FILE"

    print_fingerprint
    unset KEYSTORE_PASS
}

detect_github_repo() {
    if [[ -n "${1:-}" ]]; then
        echo "$1"
        return 0
    fi
    local remote_url
    remote_url="$(git -C "$REPO_ROOT" remote get-url origin 2>/dev/null || true)"
    if [[ "$remote_url" =~ github\.com[:/]([^/]+/[^/.]+)(\.git)?$ ]]; then
        echo "${BASH_REMATCH[1]}"
        return 0
    fi
    echo "wmdanor/keepasswm-android"
}

sync_github() {
    require_cmd gh
    require_cmd base64
    gh auth status >/dev/null
    ensure_keystore >/dev/null
    load_existing

    local repo
    repo="$(detect_github_repo "${1:-}")"
    base64 -w0 < "$KEYSTORE_PATH" | gh secret set PERSONAL_KEYSTORE_BASE64 -R "$repo"
    printf '%s' "$KEYSTORE_PASS" | gh secret set PERSONAL_KEYSTORE_PASS -R "$repo"
    printf '%s' "$KEYSTORE_PASS" | gh secret set PERSONAL_KEY_PASS -R "$repo"

    echo "Synced personal signing keystore secrets to GitHub repo '$repo':"
    echo "  - PERSONAL_KEYSTORE_BASE64"
    echo "  - PERSONAL_KEYSTORE_PASS"
    echo "  - PERSONAL_KEY_PASS"
    print_fingerprint
    unset KEYSTORE_PASS
}

cmd="${1:-ensure}"
shift || true

case "$cmd" in
    ensure)
        ensure_keystore
        ;;
    status)
        require_cmd keytool
        load_existing
        print_fingerprint
        unset KEYSTORE_PASS
        ;;
    sync-github)
        sync_github "${1:-}"
        ;;
    -h|--help|help)
        usage
        ;;
    *)
        echo "Unknown command: $cmd" >&2
        usage >&2
        exit 1
        ;;
esac
