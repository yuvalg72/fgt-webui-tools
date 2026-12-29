# Diagnostic views

[Install FG-Magic](getting-started.md) and check the device shown in **System info**. Each view collects data once when opened. Select **Refresh** for a new snapshot. Switching views cancels pending reads.

| Open | What to look for |
| --- | --- |
| **System info** | Verify the hostname, firmware, build and current REST VDOM. Review system status, global settings and system settings. |
| **ARP info** | Compare address mappings with neighbor states when a next hop appears unreachable. |
| **Local-in policy** | Review IPv4, IPv6 and automatic rules for traffic destined for the FortiGate itself. |
| **NTP info** | Compare the system clock, configured NTP servers, synchronization status and process diagnostics. |
| **Firewall policy** | Filter paged policy results and inspect object references for traffic passing through the device. |
| **IPsec tunnels** | Compare phase states, session identities and traffic counters. Open [Details](ipsec.md) for the selected connection. |

**Connection checks** shows the progress of API and CLI reads. Results appear as each check finishes. A failed CLI command can leave other results available. The panel does not continuously poll a view.

## Working across VDOMs

The **REST VDOM** field uses the URL or system status when available. Edit the field and select **Apply** to change the scope of API reads and log links. Clearing the field requests the session default.

The CLI keeps its own context. Compare its prompt with the selected VDOM before relying on named tunnel output. On a device with VDOMs disabled, the API may report `root` while the prompt shows just a hostname. See [VDOM warnings](troubleshooting.md#the-cli-and-rest-contexts-differ) for other cases.

## Reading results

Filtering and sorting operate on the rows already retrieved. A long table may span multiple pages. An empty section after a failed request does not establish that the device has no entries. Consult [collection limits](troubleshooting.md#some-results-are-missing) before making a decision.

**Minimize** returns to the WebUI. Use **Tools** or the bookmark to reopen the panel. **Close** ends the panel's CLI connection and cancels outstanding reads. Treat all displayed output as [sensitive](../SECURITY.md).
