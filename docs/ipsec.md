# IPsec sessions and controls

[FG-Magic](../README.md) collects tunnel inventory and crypto counters when you open **IPsec tunnels**. **Details** reads the selected tunnel's Phase 1 configuration, IKE status, tunnel state and available Phase 2 selectors.

## Identify a dial-up connection

A **profile** is the configured Phase 1 gateway. A **session** is one live connection to that profile. Several peers behind NAT can share an external address. A profile name in the configuration view can correspond to several entries in the monitor.

1. Filter by profile, session, member, peer ID, remote gateway, port or Phase 2 name.
2. Match **Profile / Session** with **Member / Gateway**. Compare the port and member with the FortiGate monitor. The gateway is the endpoint observed by the FortiGate. It cannot tell you how many NAT devices are in the path.
3. Open **Details** on the session row. Compare the selectors and use the profile or session log link for the question you are investigating.

![Two simulated sessions with distinct peers and ports under one read-only profile](images/dial-up.png)

FG-Magic uses the monitor's explicit `parent` field and preserves the exact session name. A numeric suffix alone does not prove a parent relationship. **Profile only** rows and unresolved dial-up identities are read-only.

## What the state shows

**Details** starts with a finding based on the inventory, such as Phase 1 not connected, some selectors down, or traffic counted in one direction only. It describes what the counters show at that moment. It does not prove a cause. Missing data is reported as undetermined.

## Before changing state

> [!WARNING]
> A reset can interrupt live traffic. Confirm the device, VDOM, session, peer and selector in an approved maintenance window. Keep the tab open until the result appears.

Opening **Details** only reads data. An operation requires HTTPS, a recognized firmware family, a verified scope, an unambiguous target and a valid session. The confirmation dialog initially focuses **Cancel**. FG-Magic checks the target again before sending a change. A changed peer or reused session name can stop the operation.

| Control | Effect |
| --- | --- |
| **Reset Phase 1** | Clears the selected tunnel's IKE association. All its selectors may disconnect. Recovery depends on the peer, FortiOS and traffic. |
| **Reset Phase 2** | Requests Down for one active selector. After verifying the transition, FG-Magic rechecks the device and selector before requesting Up. If the peer recovered, it skips the Up request. |
| **Bring up / Bring down** | Requests one transition for a single Phase 2 selector. Use Bring up for an inactive selector. |
| **Reset statistics** | Clears traffic counters for the selected tunnel. |

![Phase 1 controls and individual Phase 2 selectors in the simulated Details view](images/ipsec.png)

## If a transition is uncertain

The tool checks inventory up to four times per transition. It does not automatically retry a write. A failed Phase 2 recovery can leave the selector down. An unverified result can lock further actions in the view. Check the built-in monitor before taking any further action. Closing the panel cannot cancel a submitted request.

[Diagnostic views](diagnostics.md) · [Troubleshooting](troubleshooting.md) · [Report a bug](../SUPPORT.md#report-a-bug)
