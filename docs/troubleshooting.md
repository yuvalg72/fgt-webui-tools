# Troubleshooting

Start with [installation](getting-started.md) and the [tested environments](verification.md). Keep the browser and FortiGate security protections enabled.

## The panel stays closed

1. Confirm the bookmark's URL contains the entire encoded line beginning with `javascript:`. A link to the file on GitHub opens the file itself.
2. Use a signed-in FortiGate management tab over HTTPS. Wait for the page to load. Login pages, VPN portals and unrelated sites intentionally stay quiet.
3. Confirm the account can read system status. An expired session, redirect, denied request or unrecognized response stops launch silently.
4. Browser policy may block JavaScript bookmarks or truncate a long URL. A customized interface or reverse proxy may hide the page markers or product details the tool needs.

FG-Magic first checks the page and existing resource entries. On a possible management page it makes one same-origin status request. The panel and CLI start only after FortiGate identification succeeds. This check helps avoid accidental launches. Always verify the site yourself.

## The old version still appears

Replace the bookmark URL, reload the management tab and launch again. An existing panel keeps the version loaded in that tab. Check the sidebar against the [current build](../README.md).

## Some results are missing

Open **Connection checks**. REST and the WebSocket CLI can fail independently. Compare the affected view with the built-in GUI using the same account and scope. A role can allow some reads and deny others.

CLI commands run sequentially. A rejected command can leave later checks available. A lost connection ends the batch. A command has a 16-second timeout, or 90 seconds for Ping and Traceroute, and the buffer limit is two million characters. The CMDB client requests up to 50 pages of 500 rows and checks for repeated pages or changed revisions. Silent truncation by a monitor may be undetectable.

## The CLI and REST contexts differ

The REST selector does not switch the CLI's VDOM. With the default `root` selection, a bare prompt is accepted without warning when VDOMs are disabled or the mode is unknown. Silence alone does not prove the CLI context.

A conflicting explicit domain, a missing non-root selection in the prompt, or a missing domain in multi-VDOM or split mode can stop named tunnel diagnostics. Verify the context on the device. See [working across VDOMs](diagnostics.md#working-across-vdoms).

## A CLI tool is rejected or unavailable

- **Rejected** means the FortiGate refused the command. The model or release may not have it, or your profile may not allow `diagnose` commands. See [permissions](cli-tools.md#permissions).
- **Unavailable** with a VDOM message means the prompt did not confirm the selected VDOM. FG-Magic cannot switch the console to another VDOM yet.
- **Sessions were not listed** means the FortiGate did not confirm the address filter. The tool stops instead of printing every session.
- **Stopped** means another tool started before this one finished.
- An empty table with text in **Original output** means the format was not recognized. The text is complete.

## A reset is unavailable or unverified

Check the [IPsec target and operation requirements](ipsec.md#before-changing-state). If the result is unclear, verify the device state in the native monitor. Never repeat a disruptive action just to collect evidence.

[Prepare a bug report](../SUPPORT.md#report-a-bug) with a short, sanitized example.
