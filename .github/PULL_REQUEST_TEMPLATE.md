## Change Summary
<!-- Describe what changed, why, and any affected components (`src/Kp2aModern.Core/`, `src/keepass2android-app/modern/`, shared upstream files, manifests, workflows). -->

## Regression Tests Added / Updated
<!-- New features, bug fixes, and security hardening targeting `modern-ui` require matching regression verification. -->
- [ ] Unit / core tests added or updated (`src/Kp2aModern.Tests/`, `src/Kp2aAutofillParser.Tests/`)
- [ ] Verified locally (`./scripts/dev/security-hygiene.sh --base origin/modern-ui`, `python3 scripts/dev/check-pr-security-audit.py --self-test`, `./scripts/dev/test.sh`)
- [ ] Signed arm64 APK build verified (`./scripts/dev/install.sh --net --build-only`) *(if Android app/resources touched)*

## Type of Change
- [ ] Bug fix (non-breaking)
- [ ] Security fix / hardening
- [ ] New feature / UX enhancement
- [ ] Upstream sync (`PhilippC/keepass2android`)
- [ ] Docs / CI / tests only

---

## Transparent Security Audit Template (Required PR Comments)
> Merging into `modern-ui` requires passing `security-audit/transparent-review` on the PR's **current** `HEAD` commit SHA: **full-risk PRs** require independent `PASS` audits from **two distinct providers** (`Audit-Role: peer` posted blind first, then `Audit-Role: author` revealed from its pre-committed sealed audit); **docs- or test-only PRs** (excluding workflow/agent governance and test build/config files) qualify for **`light` mode** (one independent non-author `Audit-Role: peer` `PASS` paired with an authorized `author:` handoff). See [`docs/CROSS_AGENT_WORKFLOW.md`](../docs/CROSS_AGENT_WORKFLOW.md). New commits require re-auditing. Final preview APK testing and merge are always done by the human maintainer (`action-required:human`).

```markdown
<!-- security-audit-report -->
## Security Audit
- **Audited-Commit:** `<40-char-head-sha>`
- **Audited-By:** `<antigravity|claude|codex|human>`
- **Audit-Role:** `<peer|author>`
- **Audit-Status:** `PASS`

### Scope & Threat Surface
- Audited diff, modified modules, Android IPC/intents, untrusted KDBX inputs, and trust boundaries.

### Secrets, Memory & Clipboard
- Secret lifetime, `ScrubSensitiveState()`, lock/timeout handling, and `CopyToClipboardService` timed-clear hygiene.

### Input Validation & UI Safety
- Plain-text rendering, URL scheme allowlisting, manifest/export safety, and bounds/state checks.

### Regression Verification
- Verification commands and pass counts (`security-hygiene.sh`, `check-pr-security-audit.py --self-test`, `test.sh`, APK build).

### Findings
- `None` (or detail findings with resolution verified in this PR).
```