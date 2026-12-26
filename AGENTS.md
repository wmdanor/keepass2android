# Agent Development Guide

This is the Android app of **KeePassWM** ([`wmdanor/keepasswm-android`](https://github.com/wmdanor/keepasswm-android)), an unofficial fork of Keepass2Android. It was called KP2A Modern, in the repository `wmdanor/keepass2android`. Its companions are [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop) and [`wmdanor/keepasswm-extension`](https://github.com/wmdanor/keepasswm-extension).

- Use **KeePassWM** in text the user sees, and for the package IDs (`io.github.wmdanor.keepasswm`, `io.github.wmdanor.keepasswm_nonet`), APK files and release tags. `src/keepass2android-app/modern/Branding.targets` puts the name into inherited texts during the build, so do not edit the upstream translations for it.
- Keep the original names in the source code, project files, `KP2A_*` and `KeePassXC.*` database fields and the signing key folder `~/.config/kp2a-modern`. Changing them breaks compatibility and makes upstream merges harder.
- Write **Keepass2Android** only for the original project.

All fork additions live on **`modern-ui`**, branched off upstream Keepass2Android `main` (`5fe3c7d`). Stability and security are the top priority: `modern-ui` is protected so every new change lands via Pull Request with passing automated regression CI and a transparent GitHub Security Audit.

## Branch Topology & Governance

```text
origin/main                   # Upstream Keepass2Android history (unchanged)
  └── modern-ui (protected)   # PR-only stabilized Modern UI + Kp2aModern.Core + side-by-side builds
        ├── fix/...           # Short-lived PR branches for bug fixes
        ├── security/...      # Short-lived PR branches for security hardening
        ├── feat/...          # Short-lived PR branches for approved features
        └── sync/...          # Short-lived PR branches for upstream Keepass2Android syncs
```

### Stability & Security Priority — Mandatory PR & Transparent Security Audit Policy
1. **No direct pushes to `modern-ui`:** Branch protection requires a Pull Request targeting `modern-ui`, stale review dismissal on new pushes, resolved review threads, and strict up-to-date status checks.
2. **Required PR checks before merge:**
   - `Static Security Hygiene & Audit Gate` (`.github/workflows/modern-ui-ci.yml`: `./scripts/dev/security-hygiene.sh`, `check-pr-security-audit.py --self-test`)
   - `Unit Tests & Regression Suite` (`.github/workflows/modern-ui-ci.yml`: `./scripts/dev/test.sh`)
   - `Build & Publish Personal arm64 APKs` (`.github/workflows/modern-ui.yml`: full arm64 `Net` + `NoNet` Android build, without the signing key. `.github/workflows/modern-ui-sign.yml` then signs the APKs and publishes the PR preview, or a versioned GitHub Release on `push` to `modern-ui`)
   - `security-audit/transparent-review` (`.github/workflows/security-audit-gate.yml` -> `scripts/dev/check-pr-security-audit.py`)
3. **Risk-Scaled Cross-Agent Peer Review & Transparent Security Audit policy** (full protocol in [`docs/CROSS_AGENT_WORKFLOW.md`](docs/CROSS_AGENT_WORKFLOW.md)):
   - **One active PR & update branch before sealing:** Keep at most one active (non-parked) open PR per repository. Always update the branch with the latest `modern-ui` and get CI green before sealing the author audit (`--seal`).
   - **Full-risk PRs** (anything touching production code, passwords, encryption, sync, autofill, signing, CI, scripts, build/config files including inside test folders, or workflow/agent governance files anywhere in the tree) require **both**:
     1. An independent **blind peer code review** and **blind `## Security Audit`** (`Audit-Role: peer`) posted by a **non-author** agent provider.
     2. An **author `## Security Audit`** (`Audit-Role: author`) produced by an **isolated sub-agent**, sealed unpublished via `python3 scripts/dev/check-pr-security-audit.py --seal` (stored in `wmdanor/keepasswm-agent-relay` under `sealed/<self>/`), pre-committed via `author_audit_commitment: sha256:<hex>`, and revealed verbatim **only after** the peer posts.
   - **Light PRs** (touching **only** documentation or allowlisted test source/fixture files, excluding governance and test build/config files) require **one independent `Audit-Role: peer` review/audit** from a non-author provider, paired with an authorized `<!-- agent-handoff:v1 ... -->` issue comment declaring `author: <provider>`.
   - Each audit comment (posted as an issue comment by an authorized `OWNER`, `MEMBER`, or `COLLABORATOR`, even when providers share the same GitHub account) must include the format in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md):
     - Marker: `<!-- security-audit-report -->` (or `## Security Audit`)
     - Exact SHA: `Audited-Commit: <current PR head SHA>`
     - Provider & Role: `Audited-By: <antigravity|claude|codex|human>` and `Audit-Role: <peer|author>` (non-author peer required; two distinct providers in `full` mode)
     - Verdict: `Audit-Status: PASS`
     - All 5 required audit sections: **Scope & Threat Surface**, **Secrets, Memory & Clipboard**, **Input Validation & UI Safety**, **Regression Verification**, and **Findings**
   - **Severity, thread resolution & incremental round rules:** **Only High and Medium findings block a merge**; Low findings get a fix or short reply. Reviewers resolve the review threads they opened once verified (with a narrow reply-only Low/Informational exception after `PASS`). In Round 2+, review only new commits and earlier findings, with one full check of the final commit.
   - **Turn passing, trust boundary & limits:** Use `action-required:<claude|antigravity|human>` labels, hidden `<!-- agent-handoff:v1 ... -->` handoffs, and `<!-- agent-started:v1 ... -->` started comments. Only trust handoffs/started markers/audits from `OWNER`/`MEMBER`/`COLLABORATOR`. After **3 failed review rounds** (`Audit-Status: FAIL`; failed CI checks do not count as review rounds), continue only if every open High/Medium finding is new, undisputed, and fewer than the previous round (always stop after **5 failed review rounds**, or if a finding returns, agents disagree, or the count stops dropping; simplify code before re-patching if two review rounds in a row find problems in the same new code). `.github/workflows/cross-agent-timeout.yml` escalates to `action-required:human` after **2 hours** with no completed handoff; to retry a failed Claude run, remove and re-add `action-required:claude` (see **Recovery Steps** in [`docs/CROSS_AGENT_WORKFLOW.md`](docs/CROSS_AGENT_WORKFLOW.md)).
   - **No stale approvals:** Pushing new commits to the PR changes `HEAD` and automatically invalidates prior audit comments until fresh audits referencing the new SHA are posted.
   - **Maintainer owns final sign-off & merge:** Agents **never** merge PRs or cut releases. Once ready, hand the PR to the maintainer (`action-required:human`) with one short summary (what changed, audit results, and what to test).
4. **Regression tests are mandatory:** Every new feature, security fix, or bug fix targeting `modern-ui` must include matching regression tests in [`src/Kp2aModern.Tests/`](src/Kp2aModern.Tests/) or [`src/Kp2aAutofillParser.Tests/`](src/Kp2aAutofillParser.Tests/) whenever core logic is touched, plus a verified Android APK build when app/UI code is modified.
5. **Upstream hygiene:** Keep edits to existing upstream files minimal and isolated, never modify Classic manifests (`AndroidManifest_net.xml`, `AndroidManifest_nonet.xml`) with Modern placeholders, and never rewrite shared upstream history on `main`.

---

## Use Built-In and Proven Code First

If a problem is already solved by the language's standard library, the platform, or a well-reviewed library already in this repository, **use that. Do not write your own version.** That code has been reviewed and attacked by far more people than ours ever will be. This applies to every change, including tests, scripts, and small helpers, and matters most for anything that touches untrusted input or secrets.

Choose in this order:
1. The standard library or the platform.
2. What this repository already uses: KeePassLib, AndroidX, and the libraries already referenced by the project files.
3. A new dependency, only when 1 and 2 cannot do the job and writing it by hand would be risky. It must be widely used, actively maintained, and license-compatible. Justify it in the PR description. Do not add a dependency for something a few clear lines can do.
4. Hand-written code, only when none of the above fits. Say why in the PR description and cover edge cases and malformed input with tests.

**Never hand-write these:**

| Need | Use |
| :--- | :--- |
| URLs, hosts, query strings | `System.Uri`, `HttpUtility.ParseQueryString`; `Android.Net.Uri` for Android intents; `java.net.URI` in Java |
| Encryption, key derivation, signatures, key storage | `System.Security.Cryptography`, KeePassLib, Android Keystore |
| Random values for secrets, tokens, or nonces | `RandomNumberGenerator` or KeePassLib `CryptoRandom`, never `System.Random` |
| Comparing secrets or digests | `CryptographicOperations.FixedTimeEquals` |
| Hashes, Base64, hex | `SHA256.HashData`, `Convert.FromBase64String`, `Convert.ToHexString` |
| JSON, XML | `System.Text.Json`, `XmlReader` / `XmlWriter` |
| Paths, dates, versions | `System.IO.Path`, `DateTimeOffset`, `System.Version` |

- Do not take structured formats apart with `split`, `indexOf`, `substring`, or a regex when a parser exists. Reject what the parser rejects instead of falling back to string handling.
- Check a URL with the same parser that will later open it. Two parsers that disagree can let a bad address through.
- When you touch code that breaks this rule, replace the hand-written part if it is in scope. Otherwise mention it in the PR description.
- When reviewing or auditing, treat a hand-written version of any of the above as a finding.

---

## Quick Commands

| Task | Command |
| :--- | :--- |
| Run unit & KDBX compatibility tests | `./scripts/dev/test.sh` |
| Static security & fork-invariant diff checks | `./scripts/dev/security-hygiene.sh --base origin/modern-ui` |
| Offline PR audit-gate parser self-test | `python3 scripts/dev/check-pr-security-audit.py --self-test` |
| Build signed arm64 `Net` APK locally | `./scripts/dev/install.sh --net --build-only` |
| Build signed arm64 `NoNet` APK locally | `./scripts/dev/install.sh --nonet --build-only` |
| Build & install via ADB | `./scripts/dev/install.sh --net` |

---

## Code Map

`./scripts/dev/codemap.sh` looks up code in a local index, so you do not have to read whole files. It needs Node.js and npm. The index updates itself on each run.

| Need | Command |
| :--- | :--- |
| Find the right lines in a large file | `./scripts/dev/codemap.sh outline src/keepass2android-app/modern/ModernVaultActivity.cs` |
| Read one function with its callers and callees | `./scripts/dev/codemap.sh node <symbol>` |
| See who calls a function, or what a change can affect | `./scripts/dev/codemap.sh callers <symbol>`, `./scripts/dev/codemap.sh impact <symbol>` |

- Use `rg` to find the right area or any plain text. Use the map once you know a file or symbol name.
- It misses some calls, such as those made by Android or from XML layouts. Before you rename or delete something, confirm with `rg`.

---

## Architecture & Module Map

- **`src/Kp2aModern.Core/`**: Platform-independent C# core logic shared across tests and Android (`ModernTemplateSchema`, `ModernVaultFilterEngine`, `PasswordHealthEvaluator`, `PassphraseGeneratorEngine`, `OtpUriHelper`, KDBX template & custom-field compatibility).
- **`src/KeePassLib.Tests/`**: xUnit tests of database code which need the real KeePassLib classes, such as comparing and merging versions.
- **`src/Kp2aModern.Tests/`**: xUnit regression suite for Modern Core, search syntax, template parsing, password/passphrase health, and KDBX compatibility.
- **`src/keepass2android-app/modern/`**:
  - `ModernVaultActivity.cs`, `ModernVaultAdapters.cs`: 3-tab (`Items | Browse | Tools`) 1Password-style shell, quick filter chips, search IME handling, animated top-bar sync indicator (`ModernSyncStatusTracker.cs`), and tablet 2-pane layout.
  - `ModernEntryActivity.cs`, `ModernEntryDetailRenderer.cs`: Shared plain-text entry detail renderer with live TOTP countdown + QR modal, timed clipboard copy, and `ScrubSensitiveState()` on pause/lock.
  - `ModernEntryEditActivity.cs`, `ModernTemplateManagerActivity.cs`, `ModernTemplateEditorActivity.cs`: Template-aware editor and `_etm_*` template manager.
  - `ModernUiWidgets.cs`, `UiInterfacePreference.cs`: Shared cohesive controls (`ModernFlowLayout`, rounded buttons/inputs, icon tinting) and Modern/Classic UI preference toggle.
- **Cross-Platform UX & Releases**:
  - [`docs/CROSS_PLATFORM_UX_DECISIONS.md`](docs/CROSS_PLATFORM_UX_DECISIONS.md): Shared UX architecture contract with `wmdanor/keepasswm-desktop`.
  - [`MODERN_UI.md`](MODERN_UI.md): User install guide, side-by-side package IDs (`io.github.wmdanor.keepasswm` / `io.github.wmdanor.keepasswm_nonet`), and immutable release convention (`v1.17-wm.<N>`).
- **CI & Security Gate**:
  - `.github/workflows/modern-ui-ci.yml`, `.github/workflows/modern-ui.yml`, `.github/workflows/modern-ui-sign.yml`, `.github/workflows/security-audit-gate.yml`, `.github/workflows/cross-agent-timeout.yml`
  - `scripts/dev/security-hygiene.sh`, `scripts/dev/check-pr-security-audit.py`

---

## Android Build & Security Gotchas

1. **BundleTool fixed zip timestamp (`1981-01-01`):** `keepass2android-app.csproj` includes `RefreshSignedUniversalApkTimestamp` after `_CreateUniversalApkFromBundle` so `dotnet publish` always overwrites `publish/*-Signed.apk`.
2. **Never commit keystores:** Keep local signing keystores outside git (e.g., `~/.config/kp2a-modern/personal.keystore`). CI uses the `PERSONAL_KEYSTORE_BASE64` / `PERSONAL_KEYSTORE_PASS` / `PERSONAL_KEY_PASS` secrets of the `release` environment, which only `modern-ui` can use. Never add them as repository secrets, which any branch can read, and never check out or run pull request code in `modern-ui-sign.yml`. Changes to that workflow only take effect once they are on `modern-ui`.
3. **Plain-text & timed clipboard hygiene:** Never render untrusted KDBX fields in `WebView` or `Html.FromHtml`, never write secrets directly to `ClipboardManager` (always use `CopyToClipboardService.CopyValueToClipboardWithTimeout`), and scrub revealed secrets on `OnPause`/`OnDestroy`/lock via `ScrubSensitiveState()`.
4. **Comment hygiene:** Preserve existing comments and docstrings unrelated to your changes.

---

## Definition of Done

- [ ] Nothing hand-written duplicates a built-in or already-used library (see [Use Built-In and Proven Code First](#use-built-in-and-proven-code-first)); any exception or new dependency is justified in the PR description.
- [ ] Changes are on a PR branch targeting protected `modern-ui` (never direct push).
- [ ] `./scripts/dev/security-hygiene.sh --base origin/modern-ui` and `python3 scripts/dev/check-pr-security-audit.py --self-test` pass cleanly.
- [ ] `./scripts/dev/test.sh` passes (`Kp2aAutofillParser.Tests` + `KeePassLib.Tests` + `Kp2aModern.Tests`) with matching regression tests for any core/logic changes.
- [ ] Signed arm64 APK builds cleanly (`./scripts/dev/install.sh --net --build-only`) when Android app code or resources are modified.
- [ ] All GitHub CI checks, independent peer code review (all comments addressed or replied to), and required PR Security Audit(s) (`peer` in `light` mode, or `author` + `peer` in `full` mode, `PASS` on current `HEAD`, `security-audit/transparent-review`) are green, with the PR handed to the maintainer (`action-required:human`) for preview APK testing and merge.
