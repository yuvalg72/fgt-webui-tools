# Verification record for 0.3.5 · Automatic diagnostics

Run on 29 December 2026. Node.js 24.22.3, Playwright 1.62.0 and Chromium 156.0.8078.79. Both `npm test` and `npm run test:legacy` exited successfully.

| Check | Result |
| --- | --- |
| Unit suite | 25 passed, 0 failed |
| Browser scenarios | 65 passed, 0 failed |
| Original 0.2.6 scenarios | 12 reproduced separately |
| Real FortiGate or Microsoft Edge session | Untested |

The browser suite reads the package version and checks it against the visible sidebar in the packaged bookmarklet. CI also checks the lockfile, tracked distribution filenames, download links and version progression against the first parent of the tested commit.

## Evidence boundaries

Twenty-three launch cases exercise the packaged script. Nine unrelated or signed-out pages produce no network calls, DOM changes, focus changes or WebSockets. Eleven candidate pages produce a single status read and no panel or CLI when identification fails, navigation interrupts startup or the VDOM changes. Three positive cases cover prior same-origin GUI traffic, two clicks during a pending check and a VM identified by serial. The tests keep the status response pending to detect any early UI.

Four browser cases use synthetic responses labelled 7.2.6, 7.4.4, 7.6.8 build 3744 and 7.6.9 build 3752. Each exercises six modules, two-page policy data, a VDOM switch, navigation, lifecycle, exact CLI order without Run clicks, and the fork, source and GPLv3 links below the version. The layout checks include desktop, short-window and phone sizes. The 7.2 and 7.4 fixtures start from the bookmark URL. The 7.6 fixtures run the decoded bookmarklet body in a document with the reported CSP directive. This verifies execution after launch and the absence of blocked inline script creation. Browser policy for invoking an actual favorite requires an Edge test.

Seven CLI prompt scenarios cover a device reporting VDOMs disabled, a default root scope with no mode indicator, multi-VDOM mode from REST, split mode from the CLI, an absent non-root domain, an explicit mismatch and a matching root prompt. They check automatic system and ARP reads, named IPsec diagnostics, and the absence of writes.

Four dial-up browser cases cover two sessions behind the same simulated NAT address, client-specific Phase 1 and Phase 2 resets and a reused session name. Tests also verify separate profile and session log links, filtering, read-only shared profiles, unchanged numeric suffixes, index zero, IPv6 formatting and rejection after changes to the peer or endpoint.

The remaining 27 cases cover missing hostname, wrong scope, IPv6-only data, denied IPv6, mobile layout, unapplied scope edits, cancellation on navigation, WebSocket refusal, one denied command, automatic VDOM selection, explicit refresh without duplicate execution, closing Details during a command, invalid VPN response, missing VPN scope, Phase 2 selection, Phase 1 reset, Phase 2 reset, failed Phase 2 recovery, reset cancellation, cancel, missing token, changed device, changed tunnel, forbidden operation, rejected API result, unchanged state and confirmed transition.

The operation cases check that cancellation and a synthetic click do not submit a change. The confirmed transition verifies one submission, refreshed inventory using the readback, and availability of the correct next action without another click on Refresh. The queue tests cover closing a dialog before its first request is sent.

All HTTP requests and WebSocket events in the suites are simulated. A POST in these tests changes only fixture data. The mock server checks target, payload and synthetic CSRF header. The tests verify one IKE clear for Phase 1, Down followed by Up for one Phase 2, readback after each transition, independent peer recovery and refusal to continue after the selector or device changes. The tests also cover a missing Down transition and a denied Up request. A real administrator profile, actual device response schemas and the VPN state transitions remain to be validated.

## Reproducing the original issue

The separate baseline suite verifies the original 0.2.6 file and normalized bookmark, records both blocked script hashes and checks the 1:28094 failure location. It also reproduces eleven other conditions. The baseline suite is intentionally checking for known failures in the old version. Its counts are separate from the 90 tests for 0.3.5.

## Device test plan

Use a test appliance and a least-privilege account. Log read-only checks separately for each device. Do not perform changes to a production tunnel as a smoke test.

| Target | Favorite launch | REST and VDOM | CLI and prompt | Inventory compared | Authorization |
| --- | --- | --- | --- | --- | --- |
| 7.2 | Pending | Pending | Pending | Pending | Pending |
| 7.4 | Pending | Pending | Pending | Pending | Pending |
| 7.6.8 build 3744 | Pending | Pending | Pending | Pending | Pending |
| 7.6.9 build 3752 | Pending | Pending | Pending | Pending | Pending |
