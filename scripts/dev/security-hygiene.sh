#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

UPSTREAM_BASE="5fe3c7d"
base_ref=""

while [[ $# -gt 0 ]]; do
    case "$1" in
    --base)
        base_ref="$2"
        shift 2
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/security-hygiene.sh [--base <git-ref>]

Runs deterministic static security and fork-invariant hygiene checks over the
changed C#/Android files relative to <git-ref> (defaults to origin/modern-ui if
available, else HEAD~1).
EOF
        exit 0
        ;;
    *)
        echo "Unknown argument: $1" >&2
        exit 2
        ;;
    esac
done

if [[ -z "$base_ref" ]]; then
    if git rev-parse --verify --quiet origin/modern-ui >/dev/null; then
        base_ref="origin/modern-ui"
    elif git rev-parse --verify --quiet HEAD~1 >/dev/null; then
        base_ref="HEAD~1"
    else
        base_ref="$UPSTREAM_BASE"
    fi
fi

failures=0
fail() {
    echo "FAIL [security-hygiene]: $1" >&2
    failures=$((failures + 1))
}

# 1. Ensure no private signing keystores are tracked in git
tracked_keystores="$(git ls-files '*.keystore' '*.jks' '*.pfx' '*.p12' || true)"
if [[ -n "$tracked_keystores" ]]; then
    fail "Signing keystore/certificate file(s) tracked in git: $tracked_keystores"
fi

# 2. Ensure Classic manifests never receive Modern version placeholders
for classic_manifest in \
    "src/keepass2android-app/Manifests/AndroidManifest_net.xml" \
    "src/keepass2android-app/Manifests/AndroidManifest_nonet.xml"; do
    if [[ -f "$classic_manifest" ]] && grep -q 'modernVersion' "$classic_manifest"; then
        fail "Classic manifest $classic_manifest must not contain modernVersion placeholders."
    fi
done

# 2b. Ensure Offline & Classic manifests never request REQUEST_INSTALL_PACKAGES
for no_install_manifest in \
    "src/keepass2android-app/Manifests/AndroidManifest_modern_nonet.xml" \
    "src/keepass2android-app/Manifests/AndroidManifest_net.xml" \
    "src/keepass2android-app/Manifests/AndroidManifest_nonet.xml"; do
    if [[ -f "$no_install_manifest" ]] && grep -q 'REQUEST_INSTALL_PACKAGES' "$no_install_manifest"; then
        fail "Manifest $no_install_manifest must not declare REQUEST_INSTALL_PACKAGES."
    fi
done

# 2c. Lock screen and IPC invariants which unit tests cannot cover
app_dir="src/keepass2android-app"
if grep -q 'AppSettingsActivity' "$app_dir/QuickUnlock.cs"; then
    fail "QuickUnlock.cs must not open the settings: the user is not authenticated yet."
fi
if ! grep -q 'SettingsAccessPolicy.IsScreenAllowed' "$app_dir/settings/AppSettingsActivity.cs"; then
    fail "AppSettingsActivity.cs must check SettingsAccessPolicy before showing a screen."
fi
if ! grep -q 'ContentProvider(.*Exported = false' "$app_dir/AttachmentContentProvider.cs"; then
    fail "AttachmentContentProvider must not be exported: decrypted attachments are shared by URI grant only."
fi

if ! grep -A2 'intent.Action == Intents.CopyStringToClipboard$' "$app_dir/services/CopyToClipboardService.cs" | grep -q 'NotSticky'; then
    fail "CopyToClipboardService must not have copied secrets redelivered after the app was closed."
fi

# 2d. Fork and release workflows must only use actions pinned to a commit SHA
for workflow in \
    .github/workflows/modern-ui.yml \
    .github/workflows/modern-ui-sign.yml \
    .github/workflows/modern-ui-ci.yml \
    .github/workflows/security-audit-gate.yml \
    .github/workflows/cross-agent-timeout.yml \
    .github/workflows/release.yml; do
    if [[ ! -f "$workflow" ]]; then
        fail "Expected workflow $workflow is missing."
    elif grep -E '^[[:space:]]*(-[[:space:]]*)?uses:' "$workflow" | grep -vqE '@[0-9a-f]{40}([[:space:]]|$)'; then
        fail "$workflow uses an action which is not pinned to a commit SHA."
    fi
done

# 2e. Only the signing workflow, which never runs pull request code, may use the signing key
signing_workflow=".github/workflows/modern-ui-sign.yml"
if [[ "$(grep -rl 'PERSONAL_KEY' .github/workflows)" != "$signing_workflow" ]]; then
    fail "Only $signing_workflow may use the PERSONAL_KEY* signing secrets."
fi
if grep -qE '^[[:space:]]*(pull_request|pull_request_target):' "$signing_workflow"; then
    fail "$signing_workflow must not run on pull request events."
fi

# 3. Collect added lines across committed branch delta + working tree and check Android/KP2A security invariants
python3 - "$base_ref" <<'PY' || fail "Diff static hygiene checks failed."
import re
import subprocess
import sys

base_ref = sys.argv[1]
has_base = subprocess.run(["git", "rev-parse", "--verify", "--quiet", base_ref], capture_output=True).returncode == 0
diff_cmd = ["git", "diff", "--unified=0", base_ref] if has_base else ["git", "diff", "--unified=0", "HEAD"]
proc = subprocess.run(diff_cmd, capture_output=True, text=True, check=False)
diff_text = proc.stdout

current_file = None
violations = []

for raw_line in diff_text.splitlines():
    if raw_line.startswith("+++ b/"):
        current_file = raw_line[6:]
        continue
    if not current_file or not raw_line.startswith("+") or raw_line.startswith("+++"):
        continue

    added = raw_line[1:]
    if "security-audit-ok:" in added:
        continue

    is_modern_cs = (
        (current_file.startswith("src/keepass2android-app/modern/") or current_file.startswith("src/Kp2aModern.Core/"))
        and current_file.endswith(".cs")
    )

    if is_modern_cs:
        # Enforce plain-text rendering of untrusted KDBX fields in Modern UI
        if re.search(r"\b(WebView|LoadDataWithBaseURL|Html\.FromHtml|JavaScriptEnabled\s*=\s*true)\b", added):
            violations.append(f"{current_file}: unsafe HTML/WebView sink added in Modern UI: {added.strip()}")

        # Disallow shell / process execution sinks in Modern UI & Core
        if re.search(r"\b(Process\.Start|Runtime\.GetRuntime\(\)\.Exec)\b", added):
            violations.append(f"{current_file}: process execution sink added: {added.strip()}")

        # Disallow logging sensitive secret variables
        if re.search(r"\b(Kp2aLog\.Log|Log\.(Debug|Info|Warn|Error|Verbose))\b", added) and re.search(
            r"\b(password|masterKey|totpSecret|privateKey|rawPwd)\b", added, re.IGNORECASE
        ):
            violations.append(f"{current_file}: potential secret logging in Android/Kp2a log call: {added.strip()}")

        # Require CopyToClipboardService (timed clear) instead of raw ClipboardManager.PrimaryClip writes
        if re.search(r"\bPrimaryClip\s*=|\bSetPrimaryClip\s*\(", added):
            violations.append(
                f"{current_file}: raw ClipboardManager write bypasses CopyToClipboardService timeout: {added.strip()}"
            )

        # Prevent accidentally exporting Modern activities without explicit review
        if re.search(r"\bExported\s*=\s*true\b", added):
            violations.append(f"{current_file}: Exported = true added on Modern activity/component: {added.strip()}")

if violations:
    for v in violations:
        print(f"ERROR: {v}", file=sys.stderr)
    sys.exit(1)
print(f"OK [diff hygiene]: scanned delta against {base_ref} with 0 violations.")
PY

# 4. Validate any repo skill frontmatter if .agents/skills exists
if [[ -d ".agents/skills" ]]; then
    python3 - <<'PY' || fail "Skill frontmatter validation failed."
import glob
import sys

skills = sorted(glob.glob(".agents/skills/*/SKILL.md"))
for path in skills:
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    if len(lines) < 4 or lines[0].strip() != "---":
        print(f"ERROR: {path} missing opening YAML frontmatter '---'", file=sys.stderr)
        sys.exit(1)
    try:
        end_idx = lines[1:].index("---") + 1
    except ValueError:
        print(f"ERROR: {path} missing closing YAML frontmatter '---'", file=sys.stderr)
        sys.exit(1)
    fm = "\n".join(lines[1:end_idx])
    if "name:" not in fm or "description:" not in fm:
        print(f"ERROR: {path} frontmatter must define name and description", file=sys.stderr)
        sys.exit(1)
print(f"OK [skills]: validated frontmatter in {len(skills)} repo skills.")
PY
fi

if [[ "$failures" -ne 0 ]]; then
    exit 1
fi
echo "PASS: static security hygiene checks passed."
