# FG-Magic changelog

## 0.4.0 · 2026-12-29

This build turns FG-Magic towards its [main purpose](docs/vision.md): CLI-only capabilities in the GUI.

**New**

- **CLI tools** answers 46 questions that otherwise need typed commands. Search or browse by group, enter an address or interface, and select **Run**.
- **Find sessions** filters the session table and shows translation, policy, traffic and SD-WAN rule for each match.
- Tunnel **Details** explains what the current state shows, such as traffic in one direction only.
- **Report** previews a copy of the current view with names, addresses and serials replaced.

**Safer**

- Tunnel session keys, certificate keys and more password fields are hidden in CLI output.
- The browser asks before you leave during a Phase 2 reset.
- IPsec operations accept the CSRF cookie name reported for FortiOS 7.6.3 and later.
- A change without an answer says that the device may have applied it.

**Changed**

- Large CLI output appears about twelve times faster in a simulated test.
- The bookmark needs Chrome 100, Firefox 113 or a newer browser, or Safari with the same features.

## 0.3.5 · 2026-12-29

This experimental build consolidates the updates made since 0.3.0.

- Open a diagnostic view to collect its results automatically.
- Inspect a dial-up session separately from its shared Phase 1 profile, even when several peers share a gateway.
- Confirm a Phase 1 reset for the selected session or a Phase 2 reset for a single active selector.
- Avoid a false warning when the CLI shows a bare prompt in the default root scope and VDOM mode is disabled or unknown.
- Open the panel only after identifying a FortiGate management session.

[Update the bookmark](docs/getting-started.md#update-or-remove) · [Test coverage](docs/verification.md)
