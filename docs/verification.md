# Verification record for 0.3.5

FG-Magic targets FortiOS 7.2, 7.4 and 7.6. These results come from simulated WebUI sessions. Test your browser, permissions and firmware together on a lab device before operational use.

## Browser coverage

| Environment | Result |
| --- | --- |
| Chromium 156.0.8078.79 | 65 simulated scenarios passed |
| Playwright Firefox 153.0 | The same 65 simulated scenarios passed |
| Chrome, Edge and other Chromium-based browsers | The Chromium run covers their shared engine. Individual browser builds and policies remain unverified. |
| Safari and other browsers | Installation depends on support for JavaScript bookmarks. No test results yet. |
| Saved bookmarks on real devices | Pending for all browser and FortiOS combinations |

Run on 29 December 2026 with Node.js 24.22.3 and Playwright 1.62.0. All 25 unit tests passed. The [contributor guide](../CONTRIBUTING.md#build-and-test-locally) includes the Chromium and Firefox commands. GitHub Actions runs the Chromium suite. Firefox was checked separately.

## What the tests exercise

- **Launch** — 23 cases check page recognition, rejection of unrelated sites, session errors, navigation during verification and repeated clicks. The panel and CLI wait for a valid response.
- **Views** — Four simulated firmware builds exercise all six views, pagination, navigation, automatic CLI reads, sidebar version and credits, layout and VDOM switching.
- **Scope** — Seven cases check CLI prompts with VDOMs disabled, enabled, split, unknown or mismatched.
- **Dial-up** — Four cases check two peers sharing an address, filtering, separate session targets, read-only shared profiles and reused session names.
- **Failures and actions** — 27 cases cover partial responses, cancellation, permissions, mobile layout, resets, verification after a change and refusal to continue when the target changes.

The 7.2.6 and 7.4.4 fixtures start from the bookmark URL. The 7.6.8 build 3744 and 7.6.9 build 3752 fixtures run the decoded script under the simulated page's content security policy. This tests the script after launch. Only a real saved bookmark can confirm that a browser permits launch under the deployed policy.

HTTP and WebSocket calls use fixtures. Writes affect only simulated state. The separate legacy suite reproduces 12 known behaviors of the upstream 0.2.6 script, including the inline script failure.

## Checking a real deployment

Use a least-privilege account on a test appliance. Record the browser and OS versions, exact firmware build and whether a saved bookmark opens. Compare REST scope, CLI prompt and inventory against the built-in GUI. Test permission denials separately. Do not change a live tunnel to check installation.

[Installation](getting-started.md) · [Troubleshooting](troubleshooting.md) · [Share a sanitized report](../SUPPORT.md#report-a-bug)
