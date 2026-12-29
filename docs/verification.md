# Verification record for 0.4.0

FG-Magic targets FortiOS 7.2, 7.4 and 7.6. These results come from simulated WebUI sessions. **No version has been checked on a real FortiGate.** Test your browser, permissions and firmware together on a lab device before operational use.

## Evidence levels

| Level | Meaning | What has it |
| --- | --- | --- |
| Live-validated | Observed on a real FortiGate with FG-Magic | Nothing yet |
| Integration-tested | Real browser, real bookmark or extension, synthetic HTTPS and WebSocket appliance | Launch, System info reads, styling |
| Mock-tested | Browser with intercepted requests | All views, CLI tools, IPsec operations, Report |
| User-reported | Someone said so | The original 0.2.6 script works on 7.2 and 7.4 and fails on 7.6 |
| Untested | No result | Safari, Edge, managed browsers, single sign-on, FortiOS 8.0 |

## Browser coverage

| Environment | Result |
| --- | --- |
| Chromium 159.0.8154.112 | 73 simulated scenarios passed |
| Firefox 162.0.2 | A saved 0.4.0 bookmark opened the panel and completed three CLI reads under `script-src 'self'` |
| Firefox, full scenario suite | Not run for 0.4.0. Version 0.3.5 passed its 65 scenarios in Playwright Firefox 153 |
| Chrome, Edge and other Chromium-based browsers | The Chromium run covers their shared engine. Saved bookmarks and policies remain unverified |
| Safari and other browsers | No test results yet |

Run on 29 December 2026 with Node.js 22.24.0 and Playwright 1.62.0. All 44 unit tests passed. GitHub Actions runs the Chromium suite.

## What the tests exercise

- **Launch** — 23 cases check page recognition, rejection of unrelated sites, session errors, navigation during verification and repeated clicks.
- **Views** — Four simulated firmware builds exercise all seven views, pagination, navigation, automatic reads, sidebar credits, layout and VDOM switching.
- **CLI tools** — Every command is built and accepted for four releases. Forged values, extra words and commands that change state are refused. Browser cases cover search, invalid input, a session search, a changed VDOM, an unconfirmed filter and stopping an unfinished command.
- **Scope** — Seven cases check CLI prompts with VDOMs disabled, enabled, split, unknown or mismatched.
- **Dial-up** — Four cases check two peers sharing an address, separate session targets, read-only shared profiles and reused session names.
- **Failures and actions** — The remaining cases cover partial responses, cancellation, permissions, mobile layout, the report, cookie names, resets, leaving during a reset and refusal to continue when the target changes.

The 7.2.6 and 7.4.4 fixtures start from the bookmark URL. The 7.6.8 and 7.6.9 fixtures run the decoded script under the page's content security policy. The separate legacy suite reproduces 12 known behaviors of the upstream 0.2.6 script.

## What only a device can answer

- Whether each CLI tool exists and prints the expected format. The [tool list](cli-tools.md#evidence) marks the syntax source of each one.
- Which VDOM the console opens in, and whether global endpoints report a different VDOM.
- The CSRF cookie name on 7.6.3 and later, and whether resets work there.
- The content security policy each release sends.
- Anything on FortiOS 8.0. Operations stay blocked there.

## Checking a real deployment

Use a least-privilege account on a test appliance. Record the browser and OS versions, exact firmware build and whether a saved bookmark opens. Compare REST scope, CLI prompt and inventory against the built-in GUI. Test permission denials separately. Do not change a live tunnel to check installation.

[Installation](getting-started.md) · [Troubleshooting](troubleshooting.md) · [Share a sanitized report](../SUPPORT.md#report-a-bug)
