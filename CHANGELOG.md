# FG-Magic changelog

## 0.3.5 · 2026-12-29

This experimental build consolidates five updates that previously shared the 0.3.0 label. Versions 0.3.1 through 0.3.4 were never published separately.

- Diagnostics start automatically when a view opens. The sidebar credits the fork, original project and GPLv3 license.
- IPsec Details offers separate Reset Phase 1 and Reset Phase 2 actions with confirmation.
- Dial-up IPsec distinguishes shared profiles from individual sessions behind NAT.
- A bare CLI prompt no longer triggers a warning for the default root scope when VDOMs are disabled or their mode is unknown.
- The panel opens only after a successful FortiGate management check. Other pages stay quiet.

The only change to the latest bookmarklet is its displayed version. CI now checks for a version increase when the distributed files change.

**Upgrade** by replacing the whole favorite URL with the contents of [FG-Magic-0.3.5.txt](dist/FG-Magic-0.3.5.txt) and reloading the GUI. Check for **FG-Magic / 0.3.5** in the sidebar. Keep your previous favorite separately for rollback.

See the [verification record](docs/verification.md) for simulated coverage and pending real-device tests.
