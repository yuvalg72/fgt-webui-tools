# Architecture and threat models

This describes version 0.4.0. It is based on the source, simulated tests and the [extension experiment](research/extension.md). No part of it has been confirmed on a real FortiGate.

## Components

```mermaid
flowchart LR
  bookmark[Saved bookmark] --> launch
  subgraph tab[FortiGate management tab]
    launch[launch.js<br>Is this a FortiGate page?] --> main[main.js<br>Panel and navigation]
    main --> views[modules.js · vpn.js<br>Views and guarded actions]
    main --> tools[tools.js<br>CLI tools page]
    views --> api[api.js<br>REST client]
    views --> cli[cli.js<br>Console queue]
    tools --> cli
    catalog[catalog.js<br>Tool list and allowlist] --> tools
    catalog --> cli
    main --> report[report.js<br>Sanitized report]
  end
  api -->|HTTPS /api/v2| fgt[(FortiGate)]
  cli -->|WSS /ws/cli/open| fgt
  report -->|User saves a file| disk[(Computer)]
```

| Part | Contract |
| --- | --- |
| `launch.js` | Stays silent on any page that is not a signed-in FortiGate. |
| `api.js` | Same origin only. Four POST paths. Withholds a response from another VDOM. |
| `catalog.js` | One list builds the CLI tools page and the allowlist. A command that is not on it cannot be sent. |
| `cli.js` | One command at a time, with a timeout. Ends on a confirmed prompt. Hides keys and passwords before anything is displayed. |
| `vpn.js` | Checks the device, VDOM, tunnel and peer again before a change, then verifies the result. |
| `report.js` | Replaces known identifiers. Leaves CLI output out unless the user includes it. |

The panel uses its own shadow root and none of the FortiGate page's private elements, scripts or styles.

## Adding a CLI tool

Add one entry to `src/catalog.js`: a title, the command and an optional note. The page, search, allowlist and tests follow from it. Add a parser in `cli.js` only when real output is available to test it against. The build stops if the bookmark passes Firefox's limit of 65,536 characters.

## How a session search stays bounded

```mermaid
sequenceDiagram
  actor Admin
  participant Panel
  participant Queue as Console queue
  participant FGT as FortiGate
  Admin->>Panel: Destination and port, Run
  Panel->>Queue: Clear filter, set filter, show filter, list
  Queue->>FGT: Open one console session
  FGT-->>Queue: Prompt with VDOM
  Note over Queue: Stop if the VDOM is not confirmed
  Queue->>FGT: Filter commands
  FGT-->>Queue: Active filter
  Note over Queue: Stop unless an address is active on this connection
  Queue->>FGT: List sessions
  FGT-->>Queue: Matching sessions
  Queue-->>Panel: Redacted text and table
```

## Compatibility

| | 7.2 | 7.4 | 7.6 | 8.0 |
| --- | --- | --- | --- | --- |
| Views and CLI tools | Simulated | Simulated | Simulated | Allowed, untested |
| IPsec operations | Simulated | Simulated | Simulated, including the reported cookie name of 7.6.3 | Blocked until tested |
| `sdwan service` form | Old | Old before 7.4.4 | `service4` | `service4` assumed |

FG-Magic reads the reported version only where behavior differs. An unknown release opens for viewing with operations disabled. See the [verification record](verification.md) for browsers.

## What is protected, and from whom

The assets are the administrator's session, tunnel keys and other secrets in CLI output, network details on screen, and the state of live tunnels. The operator is an authorized administrator on a device they trust.

One limit applies to every design below. **Script that already runs in the FortiGate page holds the same session.** FG-Magic cannot defend against it, and it can read an open panel.

### Bookmarklet (current)

```mermaid
flowchart LR
  repo[GitHub repository] -->|Copy by hand| bm[Bookmark store and browser sync]
  bm -->|Click| page
  subgraph origin[Trust boundary: FortiGate origin]
    page[Page scripts] <-->|Same world| fgm[FG-Magic]
  end
  origin -->|Session cookie| fgt[(FortiGate)]
```

| STRIDE | Threat | Control | Remaining risk |
| --- | --- | --- | --- |
| Spoofing | A look-alike page opens the panel | Launch checks. Contacts only the page's own origin | The user must check the address |
| Tampering | A changed file or bookmark | Reproducible build, checksums, CI rebuild | Checksums sit beside the file. Releases are not signed |
| Tampering | Misread console output | Host and VDOM must match the confirmed prompt. Changes never depend on CLI output | Prompt detection relies on text, because the console has no message format |
| Repudiation | A change without a clear record | Confirmation names the target. FortiOS logs the administrator | FG-Magic keeps no log |
| Information disclosure | Keys or names shared in screenshots | Key and password filter, sanitized report | Filtering is best effort |
| Denial of service | Very large output, or a tunnel left down | Confirmed session filter, size and time limits, warning before leaving mid-reset | A crash during a reset |
| Elevation of privilege | Text becomes a command or markup | Allowlist patterns, text-only rendering, four POST paths | None known |

### Extension (experiment only)

```mermaid
flowchart LR
  store[Extension store and publisher account] -->|Automatic update| ext[Service worker]
  ext -->|Inject after a click| iso
  subgraph origin[Trust boundary: FortiGate origin]
    page[Page scripts] -. shared DOM .- iso[FG-Magic in an isolated world]
  end
  iso -->|Session cookie| fgt[(FortiGate)]
```

| STRIDE | What changes compared with the bookmarklet |
| --- | --- |
| Spoofing | The store names a publisher. A look-alike listing becomes possible |
| Tampering | Signed packages. **A stolen publisher account can push code to every user at once** |
| Repudiation | Store version history |
| Information disclosure | Page hooks did not see its requests in the experiment. The open panel is still readable |
| Denial of service | A policy or store decision can disable it for everyone |
| Elevation of privilege | Limited to `activeTab` and `scripting`. A host permission would widen it to every matching site |

### Shared core with both targets (proposed)

```mermaid
flowchart LR
  src[One reviewed source] --> ci[CI: tests and reproducible build]
  ci --> bm[Bookmarklet]
  ci --> pkg[Extension package]
  subgraph release[Trust boundary: release credentials]
    pkg --> store[Store listing]
  end
  bm --> tab[FortiGate tab]
  store --> tab
```

Both sets of threats apply. Three are specific to sharing a core:

- **Tampering:** one bad change reaches both targets. The same tests must run against both before a release.
- **Information disclosure:** an extension-only feature could weaken the core. Extension APIs stay in the thin entry point.
- **Denial of service:** the targets drift apart. Both are built from one version number.

[Proposed decision](adr/0001-delivery-model.md) · [Security policy](../SECURITY.md)
