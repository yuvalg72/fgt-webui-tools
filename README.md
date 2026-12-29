# FG-Magic 0.3.5 · FortiGate WebUI Tools

**[FG-Magic by yuvalg72](https://github.com/yuvalg72/fgt-webui-tools)** is a fork of [fwsec/FortiGate WebUI Tools](https://github.com/fwsec/fgt-webui-tools), distributed under the [GNU GPLv3](LICENSE).

Open a single bookmark in an authorized FortiGate WebUI session to collect system, ARP, policy, NTP and IPsec diagnostics. FG-Magic builds its own Tools panel without loading inline Prism scripts or depending on FortiOS navigation elements.

**[Get the bookmarklet](dist/FG-Magic-0.3.5.txt)** · [Readable JavaScript](dist/FG-Magic-0.3.5.js) · [Changelog](CHANGELOG.md) · [מדריך בעברית](docs/quickstart-he.md)

This experimental fork targets FortiOS 7.2, 7.4 and 7.6. The [offline checks](docs/verification.md) use simulated devices. Verification in Edge on real appliances is pending.

![System information with automatic diagnostics and the project credits, using simulated data](docs/images/fg-magic.png)

## Use in a lab

1. Save [FG-Magic-0.3.5.txt](dist/FG-Magic-0.3.5.txt) as plain text. Inspect the [readable build](dist/FG-Magic-0.3.5.js) or the modules in [src](src).
2. In Edge create a separate favorite. Edit its URL to contain the entire single line from the TXT file, starting with `javascript:`. Keep the URL encoding intact. The JS file is for source review.
3. Reload the FortiGate GUI over HTTPS. Sign in with a least-privilege account, wait for the page to finish loading and select the favorite.
4. System info starts automatically. Check the hostname, version and REST VDOM. The scope comes from the URL or the status response when available. Apply appears only when you edit this field. Clearing it requests the session default.
5. Compare System info, ARP, local-in IPv4 and IPv6, NTP, firewall policies and IPsec against the built-in GUI or console. Expand Connection checks to see API and CLI state. Start with reads only.
6. Minimize to return to the native UI. Reopen through Tools or use the bookmark again. Close ends the local view, cancels pending reads and closes its CLI connection. Reload the browser to remove any older bookmarklet first.

If a favorite is blocked, leave browser and FortiGate protections in place. Record the exact firmware, profile class, symptom, sanitized path and error category. Never send cookie values, configuration, full console transcripts or HAR files.

## When the bookmark opens

Select the favorite **after signing in and waiting for the FortiGate WebUI to load**. On an unrelated page the bookmark exits silently, without adding a panel, taking focus or opening a connection. The first check looks at existing WebUI elements and same-origin resource timing entries. It does not read cookies.

On a possible management page FG-Magic makes one same-origin, read-only system status request. The panel and CLI start only after the response confirms a successful FortiGate status with firmware and product identification. The first view reuses that response. A login page, expired session, denied status request or unrecognized product leaves the page unchanged.

If the panel stays closed on your own device, verify that the session is active and the administrator profile can read system status. A customized GUI or a proxy that hides the expected page markers or product fields can prevent identification. Keep browser protections in place.

## Automatic diagnostics

Opening a view collects its data once. Results appear as they arrive. Refresh starts a new collection for that view. Switching views cancels its pending requests. The links below the version identify the fork, original project and license. They open GitHub in a separate tab only when clicked.

| View | Automatic reads |
| --- | --- |
| System info | Status, global settings and system settings |
| ARP info | ARP entries and neighbor states |
| Local-in policy | IPv4, IPv6 and automatic rules |
| NTP info | Clock, NTP servers, settings and three CLI checks |
| Firewall policy | Policy pages and object references |
| IPsec tunnels | Tunnel inventory and crypto counters |
| IPsec Details | Phase 1, IKE, tunnel state and distinct Phase 2 names for the selected tunnel, subject to scope and name checks |

## CLI prompts and VDOMs

FortiOS can return `root` through REST even when VDOMs are disabled and the CLI prompt shows only the hostname. FG-Magic checks mode indicators from the existing system status and global settings reads. A bare prompt with `root` is quiet when VDOM mode is disabled or unreported. This does not establish the CLI domain.

A different explicit CLI domain always triggers a warning when a REST domain is selected. A missing domain also triggers a warning for a non-root selection or a device reporting multi-VDOM or split mode. In those cases, named tunnel diagnostics stop. REST verification for VPN operations is unchanged.

## Dial-up IPsec

A Phase 1 **profile** is the configured gateway. A **session** is one runtime connection to that profile. FortiOS can show the profile in the tunnel configuration and the session name in the monitor. A numeric suffix can be part of a configured name, so FG-Magic uses the monitor’s explicit `parent` field and preserves `name` verbatim.

- Each session has its own row. Filter by profile, session name, member or peer ID, remote address, port or Phase 2 name. The monitor may omit some fields.
- The gateway and port are the endpoint visible to the responding FortiGate. Several clients behind NAT can share an address. The public endpoint cannot reveal how many NAT devices are in the path.
- **Details** separates profile configuration from session status and links to each log filter. A reported shared profile is labelled **Profile only**. Shared profiles and unresolved dial-up identities are read-only.
- A reset targets the selected session. The tool compares the current peer, gateway, port, index, tunnel identity and selector before writes. A changed identity stops the operation. It never substitutes the parent as a fallback.

![Two simulated dial-up sessions sharing one external address and a read-only profile](docs/images/dial-up.png)

## IPsec resets

Open **IPsec tunnels → Details**. Reading a tunnel never changes it. A live operation requires a separate confirmation with the device, VDOM and target. **Cancel** has initial focus. A reset may interrupt traffic. Keep the tab open until the outcome appears.

| Control | Target and effect |
| --- | --- |
| **Reset Phase 1** | Clears the selected tunnel’s IKE association using the original `ike/clear` action. All its selectors can lose connectivity. Reconnection depends on FortiOS, peer behavior and traffic. |
| **Reset Phase 2** | For one active selector, requests Down, verifies it, then rechecks the appliance, VDOM, tunnel, selector name, serial and traffic selectors before requesting Up. It skips the Up request if the peer has already recovered. |
| **Bring up / Bring down** | Requests a single transition for the selected Phase 2. Use Bring up for an inactive selector. |
| **Reset statistics** | Resets the tunnel's traffic counters only. |

Phase 2 reset is a two-step operation. The tool polls the inventory up to four times per transition. It stops on an ambiguous target, missing scope, failed verification or rejection. A failed recovery can leave the selector down. Check the native VPN monitor before taking further action. There is no automatic write retry. Closing a tab cannot undo a submitted request.

![IPsec phase controls for a simulated tunnel](docs/images/ipsec.png)

## Behavior and limits

- The isolated panel does not require Prism, legacy styling, private Angular elements, a separate server, a browser extension or a saved API token. Data collection uses only the management origin. It has no remote updater or persistent storage.
- REST reads validate status and shape. Lists have local sorting, filtering and paging. CMDB reads request up to 50 pages of 500 rows and report detected repetition, truncation or revision changes. A monitor that silently truncates a response cannot always be detected.
- The WebSocket CLI uses the existing GUI session. It has a fixed command list, one in-flight command, a 16-second limit and a two-million-character buffer limit. A lost connection ends the batch. An individual command rejection leaves subsequent checks available. Closing Details cancels its outstanding commands. A REST VDOM does not change the CLI context. Check the prompt shown with each response. Dynamic VPN names have a restricted character set. The redaction filter is best effort. Treat all CLI output as sensitive.
- Operations require HTTPS, a recognized version family, verified tunnel scope, a unique target and an unambiguous CSRF token. The client rereads system and inventory identity, checks the API response and updates the table from the readback. When no readback is available it requests a fresh inventory. An unverified outcome locks further changes in that view. FortiOS remains the authority for user privileges. A rejected, ambiguous or unverified outcome must be reconciled in the native monitor before another action. No automatic write retries.
- IPsec state changes can be asynchronous. REST and WebSocket paths, response fields, prompt framing, native log routes and browser bookmark handling may vary by firmware, authentication configuration, appliance or profile. No production certification is implied.

## Build and test

Use Node 20+ and Python 3.10+ with Chromium. The checked-in dist files work without installing build tools.

```sh
npm ci
python3 -m pip install -r tests/requirements.txt
# If a system Chromium is unavailable, install the Playwright browser
python3 -m playwright install chromium
npm test
npm run test:legacy
```

Use `CHROMIUM_PATH` to select an existing Chromium binary. `npm run build` bundles the modules, produces a readable IIFE and a URL-encoded single-line bookmarklet, and checks the serialized JavaScript. `npm test` rebuilds before testing. Tests use synthetic pages, intercept HTTP and replace WebSocket. They do not require a firewall or credentials.

### Versioning

The panel, filenames and browser tests read the version from `package.json`. Every change to the distributed files needs a higher version. Use `npm version patch --no-git-tag-version` for a fix or `npm version minor --no-git-tag-version` for a new feature. Run `npm test` to rebuild both files and `SHA256SUMS`. Keep only the current pair in `dist/`, update the download links, screenshots, verification record and changelog, then stage the changes. Run `node tests/check-version.mjs origin/main` against an up-to-date base before opening a pull request.

## Documentation

- [מדריך שימוש בעברית](docs/quickstart-he.md)
- [Test record](docs/verification.md)

## Provenance and license

Based on FortiGate WebUI Tools 0.2.6 by Danny Jung, with contributions by Ahmed El-Marakby, Cameron Perrin, Murat Atay, James Shopland and David Bolt. Baseline commit [11ee99ca](https://github.com/fwsec/fgt-webui-tools/commit/11ee99caed5a656221ca032cec26edd9dc8b4b9a). The [original source](fgt_webui_tools_v0.2.6.js) is unchanged. The legacy test fixture matches the [upstream bookmarklet](https://github.com/fwsec/fgt-webui-tools/blob/11ee99caed5a656221ca032cec26edd9dc8b4b9a/README.md) with backticks URL-encoded. See the [original Fortinet Community discussion](https://community.fortinet.com/t5/Support-Forum/FortiGate-WebUI-Tools-gt-IPsec-VPN-debug/m-p/282214).

To remove the fork, close Tools, reload the GUI and delete its favorite. Keep your previous bookmark separately if you need to roll back.

Modified 29 December 2026 for FG-Magic 0.3.5. The UI, transport clients, validation and tests have been rewritten. Distributed under [GNU GPL version 3](LICENSE), without warranty.
