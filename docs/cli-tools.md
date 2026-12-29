# CLI tools

Open **CLI tools** in the sidebar, choose a group or search, and select **Run**. Each tool replaces a command you would otherwise look up and type. Nothing runs until you select it, and no tool changes the configuration.

![A search for sessions to one destination, answered as a table](images/cli-tools.png)

## How a tool runs

- The exact command stays visible, so you can check it or repeat it in the native console.
- An input accepts one address, host name, port or interface name. Anything else is refused before it reaches the FortiGate. Interface names are suggested from the device when your role can read them.
- Known formats become tables you can sort and filter. **Original output** stays available below the table. Everything else appears as the FortiGate printed it. Keys and passwords are hidden in both.
- Only one command runs at a time. Starting another stops the previous one by closing its console session.
- A command that takes an input answers for one VDOM. It stops if the CLI prompt does not confirm the VDOM you selected. See [VDOM differences](troubleshooting.md#the-cli-and-rest-contexts-differ).

**Find sessions** sets a session filter, reads it back and lists sessions only if the FortiGate confirms an address in the filter. This avoids printing the whole session table of a busy firewall. The filter belongs to that console session and disappears with it. The tool cannot clear sessions.

**Ping** and **Traceroute** send traffic from the FortiGate. Every other tool only reads.

## Permissions

Your administrator profile decides what works. From FortiOS 7.4.2 a separate profile setting controls `diagnose` commands, and it is reported to be off by default for profiles other than `super_admin`. A refused command shows **Rejected** and leaves the other tools usable.

## Evidence

No tool here has been checked on a real FortiGate through FG-Magic. **Published** means a Fortinet article, a documentation extract or a parser built from real device output shows the command. **Confirm** means the command comes from general FortiOS practice and still needs that check. A command that a model or release does not know is rejected without any effect. [Report what you see](../SUPPORT.md) to help move a row forward.

## Performance

The dashboard shows totals. These commands show which process, threshold, crash or sensor is behind them.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| CPU, memory and uptime | `get system performance status` | Text | Published |
| Busiest processes | `diagnose sys top 1 30 1` | Table | Published |
| Conserve mode | `diagnose hardware sysinfo conserve` | Text | Published |
| Memory breakdown | `diagnose hardware sysinfo memory` | Text | Confirm |
| Crash log | `diagnose debug crashlog read` | Text | Confirm |
| Temperature, fans and power | `execute sensor list` | Text | Confirm |
| Firmware partitions | `diagnose sys flash list` | Text | Confirm |
| Engine and signature versions | `diagnose autoupdate versions` | Text | Confirm |
| FortiGuard servers | `diagnose debug rating` | Text | Confirm |

## Sessions

The GUI has session views. This search puts the translation, policy and SD-WAN rule of each match in one table.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| Find sessions | `diagnose sys session list` | Table | Published |
| Session table statistics | `diagnose sys session stat` | Text | Confirm |
| IP pool use | `diagnose firewall ippool-all stats` | Text | Confirm |
| Traffic shapers | `diagnose firewall shaper traffic-shaper list` | Text | Confirm |
| Per-IP shapers | `diagnose firewall shaper per-ip-shaper list` | Text | Confirm |
| Resolved FQDN objects | `diagnose firewall fqdn list-all` | Text | Published |

## Routing

The GUI shows active routes and neighbor states. These commands add inactive candidates, policy routes created by SD-WAN, the kernel table and the prefixes exchanged with a peer.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| Which route is used? | `get router info routing-table details {ip}` | Text | Published |
| All candidate routes | `get router info routing-table database` | Text | Confirm |
| Policy routes | `diagnose firewall proute list` | Text | Published |
| Kernel routes | `get router info kernel` | Text | Confirm |
| BGP summary | `get router info bgp summary` | Table | Published |
| BGP neighbor detail | `get router info bgp neighbors {ip}` | Text | Published |
| BGP routes sent | `get router info bgp neighbors {ip} advertised-routes` | Text | Published |
| BGP routes received | `get router info bgp neighbors {ip} received-routes` | Text | Published |
| OSPF neighbors | `get router info ospf neighbor` | Text | Confirm |
| OSPF interfaces | `get router info ospf interface` | Text | Confirm |
| OSPF database | `get router info ospf database brief` | Text | Confirm |

## SD-WAN

The GUI charts link quality. The rule command shows the order in which a rule currently prefers its members.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| Link health | `diagnose sys sdwan health-check status` | Table | Published |
| Members | `diagnose sys sdwan member` | Text | Confirm |
| Why a rule picks a link | `diagnose sys sdwan service4` | Text | Published |
| SLA history | `diagnose sys sdwan intf-sla-log {name}` | Text | Published |

FortiOS before 7.4.4 uses `diagnose sys sdwan service`. The tool picks the form for the reported version.

## VPN

The GUI shows tunnel state and traffic. These commands show security associations, offload state and error counters.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| Tunnel summary | `get vpn ipsec tunnel summary` | Table | Confirm |
| IKE gateway | `diagnose vpn ike gateway list name {name}` | Text | Published |
| Phase 2 SA and offload | `diagnose vpn tunnel list name {name}` | Text | Published |
| Crypto engine use | `diagnose vpn ipsec status` | Text | Confirm |

## Interfaces

Driver counters explain errors and drops that a port status light does not.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| Port errors and drops | `diagnose hardware deviceinfo nic {name}` | Text | Confirm |
| Kernel interface state | `diagnose netlink interface list {name}` | Text | Confirm |
| LACP partner state | `diagnose netlink aggregate name {name}` | Text | Confirm |
| Optical levels | `get system interface transceiver` | Text | Confirm |
| LLDP neighbors | `diagnose lldprx neighbor summary` | Text | Confirm |

## HA

These commands show why a unit became primary and the checksum of each configuration part on every member.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| Cluster status | `get system ha status` | Text | Published |
| Compare checksums | `diagnose sys ha checksum cluster` | Text | Published |
| Event history | `diagnose sys ha history read` | Text | Confirm |
| Heartbeat and priority | `diagnose sys ha dump-by vcluster` | Text | Confirm |

## Reachability

Probes leave from the FortiGate itself, not from your computer.

| Tool | Command | Result | Syntax |
| --- | --- | --- | --- |
| Ping | `execute ping {host}` | Text | Published |
| Traceroute | `execute traceroute {host}` | Text | Published |
| DNS servers | `diagnose test application dnsproxy 3` | Text | Confirm |

Missing a command you type every week? [Request it](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=feature-request.yml). The [product vision](vision.md) explains what qualifies.
