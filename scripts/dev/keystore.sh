#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=env.sh
source "$REPO_ROOT/scripts/dev/env.sh"

CFG_DIR="${KP2A_MODERN_CONFIG_DIR:-$HOME/.config/kp2a-modern}"
KEYSTORE_PATH="$CFG_DIR/personal.keystore"
ENV_FILE="$CFG_DIR/keystore.env"
KEY_ALIAS="kp2a"
# Only workflows running on this branch may read the signing key
RELEASE_ENVIRONMENT="release"
RELEASE_BRANCH="modern-ui"
SIGNING_SECRETS=(PERSONAL_KEYSTORE_BASE64 PERSONAL_KEYSTORE_PASS PERSONAL_KEY_PASS)

usage() {
    cat <<'EOF'
Usage: scripts/dev/keystore.sh <command> [args]

Commands:
  ensure                 Create a new ~/.config/kp2a-modern/personal.keystore if missing and print SHA-256 fingerprint
  status                 Print existing keystore path and SHA-256 signing certificate fingerprint
  sync-github [repo]     Store the signing key in the repository's "release" environment, which only modern-ui
                         can use, and delete copies stored as repository secrets, which any branch can read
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
    if is_release_key; then
        echo "This is the key which signs the KeePassWM releases."
    else
        echo "Warning: this is not the key which signs the KeePassWM releases. APKs signed with it cannot update an" >&2
        echo "installed release, and releases cannot update them. Restore the release key from its backup to change that." >&2
    fi
}

is_release_key() {
    local fingerprint
    fingerprint="$(KEYSTORE_PASS="$KEYSTORE_PASS" keytool -list -v \
        -keystore "$KEYSTORE_PATH" \
        -alias "$KEY_ALIAS" \
        -storepass:env KEYSTORE_PASS 2>/dev/null \
        | sed -n 's/^[[:space:]]*SHA256: //p' | tr -d ':' | tr '[:upper:]' '[:lower:]')"
    [[ "$fingerprint" == "$(<"$REPO_ROOT/scripts/dev/signing-cert.sha256")" ]]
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

    if [[ ! -f "$KEYSTORE_PATH" && -f "$ENV_FILE" ]]; then
        echo "Error: $ENV_FILE exists without $KEYSTORE_PATH; refusing to overwrite the password of a missing key." >&2
        exit 1
    fi

    echo "No signing key found in $CFG_DIR. Creating a NEW one." >&2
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

# Installed apps only accept updates signed with the same key, so never upload another one.
require_release_key() {
    if ! is_release_key; then
        echo "Error: $KEYSTORE_PATH is not the key which signs the KeePassWM releases. Nothing was changed on GitHub." >&2
        exit 1
    fi
}

limit_environment_to_release_branch() {
    local repo="$1" api policies
    api="repos/$repo/environments/$RELEASE_ENVIRONMENT"
    if [[ "$(gh api "$api" --jq '.deployment_branch_policy.custom_branch_policies' 2>/dev/null || true)" != "true" ]]; then
        gh api -X PUT "$api" --input - >/dev/null \
            <<<'{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}'
    fi
    policies="$(gh api "$api/deployment-branch-policies" --jq '.branch_policies[] | "\(.type) \(.name)"')"
    if [[ -z "$policies" ]]; then
        gh api -X POST "$api/deployment-branch-policies" -f name="$RELEASE_BRANCH" -f type=branch >/dev/null
        policies="$(gh api "$api/deployment-branch-policies" --jq '.branch_policies[] | "\(.type) \(.name)"')"
    fi
    if [[ "$policies" != "branch $RELEASE_BRANCH" ]]; then
        echo "Error: the $RELEASE_ENVIRONMENT environment must allow only the branch $RELEASE_BRANCH, but allows:" >&2
        echo "$policies" >&2
        echo "Fix it at https://github.com/$repo/settings/environments and run this again." >&2
        exit 1
    fi
}

sync_github() {
    require_cmd gh
    require_cmd base64
    require_cmd keytool
    gh auth status >/dev/null
    load_existing
    require_release_key

    local repo
    repo="$(detect_github_repo "${1:-}")"
    limit_environment_to_release_branch "$repo"
    base64 -w0 < "$KEYSTORE_PATH" | gh secret set PERSONAL_KEYSTORE_BASE64 --env "$RELEASE_ENVIRONMENT" -R "$repo"
    printf '%s' "$KEYSTORE_PASS" | gh secret set PERSONAL_KEYSTORE_PASS --env "$RELEASE_ENVIRONMENT" -R "$repo"
    printf '%s' "$KEYSTORE_PASS" | gh secret set PERSONAL_KEY_PASS --env "$RELEASE_ENVIRONMENT" -R "$repo"
    echo "Stored the signing key in the $RELEASE_ENVIRONMENT environment of $repo, which only $RELEASE_BRANCH can use."

    # A workflow on any branch can read repository secrets, so none may be left there.
    local repo_secrets name
    repo_secrets="$(gh secret list -R "$repo" --json name --jq '.[].name')"
    for name in "${SIGNING_SECRETS[@]}"; do
        if grep -qx "$name" <<<"$repo_secrets"; then
            gh secret delete "$name" -R "$repo"
            echo "Deleted the repository secret $name."
        fi
    done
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
