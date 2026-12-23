#!/usr/bin/env bash
set -euo pipefail

# Reproducibly builds tests/e2e/fixtures/e2e_test_vault.kdbx from the plain-text
# synthetic XML source using keepassxc-cli (proven KeePassXC KDBX4 writer).
# All entries and the master password are 100% made-up test fixtures.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
XML_FILE="$SCRIPT_DIR/fixtures/e2e_test_vault.xml"
KDBX_FILE="$SCRIPT_DIR/fixtures/e2e_test_vault.kdbx"
MASTER_PASSWORD="${E2E_VAULT_PASSWORD:-e2e-test-master-pass}"

if ! command -v keepassxc-cli >/dev/null 2>&1; then
    echo "Error: keepassxc-cli is required to regenerate $KDBX_FILE (e.g. sudo apt-get install keepassxc)." >&2
    exit 1
fi

tmp_kdbx="$(mktemp --suffix=.kdbx)"
trap 'rm -f "$tmp_kdbx"' EXIT
rm -f "$tmp_kdbx"

printf '%s\n%s\n' "$MASTER_PASSWORD" "$MASTER_PASSWORD" | \
    keepassxc-cli import --set-password --decryption-time 100 "$XML_FILE" "$tmp_kdbx" >/dev/null

# Sanity-check the generated KDBX4 file by listing entries with keepassxc-cli
printf '%s\n' "$MASTER_PASSWORD" | keepassxc-cli ls -R "$tmp_kdbx"

mv -f "$tmp_kdbx" "$KDBX_FILE"
echo "Generated $KDBX_FILE ($(wc -c < "$KDBX_FILE") bytes)"
