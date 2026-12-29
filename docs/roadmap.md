# Roadmap

Work is ordered by dependency and evidence. There are no dates. The [product vision](vision.md) decides what qualifies, and [GitHub issues](https://github.com/yuvalg72/fgt-webui-tools/issues) hold the acceptance criteria.

## Order of work

```mermaid
flowchart LR
  tools[0.4.0<br>CLI tools] --> device[Check on real devices]
  device --> vdom[Choose the CLI VDOM]
  device --> tables[More tables]
  vdom --> explain[Explain one connection]
  tables --> explain
  tables --> compare[Run again and compare]
  device --> extension[Extension on a real FortiGate]
  extension --> gate{Owner decision<br>Delivery model}
  gate --> live[Guided live debugging]
```

| Horizon | Outcome | Leaves this horizon when |
| --- | --- | --- |
| **Now** | The 46 tools are known to work on real devices, or are corrected | Each tool has a result on at least one 7.4 or 7.6 device |
| **Next** | Several commands combine into one answer | An administrator gets a connection or tunnel explanation without reading raw output |
| **Later** | Live debugging runs and always cleans up | The delivery decision is made and cleanup is proven on a device |
| **Exploratory** | CLI-only changes, with confirmation | The owner accepts the risk of each operation separately |

### Decision gates

1. **Evidence.** No tool leaves experimental status without a result from a real device.
2. **Delivery.** [ADR 0001](adr/0001-delivery-model.md) needs the owner's approval before any extension release.
3. **Changes.** Each new state-changing command needs its own approval, target check and result check.

## Scored backlog

Each factor runs from 1 to 5. Score is 3 × value + 3 × CLI gap + 2 × frequency + 2 × feasibility + safety, scaled to 100. The scores are a judgement, not measured demand. Treat differences under five points as equal.

### Incremental

| Score | Capability | Value | CLI gap | Frequency | Feasibility | Safety | Horizon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 93 | Check every CLI tool on real devices | 5 | 5 | 5 | 3 | 5 | Now |
| 87 | Run tools in a chosen VDOM on multi-VDOM devices | 5 | 5 | 4 | 3 | 4 | Now |
| 87 | Run again and compare: counter changes between two runs | 4 | 5 | 4 | 4 | 5 | Next |
| 84 | HA checksum comparison that names the differing part | 4 | 5 | 3 | 4 | 5 | Next |
| 82 | Explain refused commands by role, model or release | 4 | 4 | 4 | 4 | 5 | Now |
| 82 | CLI-only settings viewer | 4 | 5 | 3 | 4 | 4 | Next |
| 80 | Tables for more command output | 3 | 4 | 5 | 4 | 5 | Now |
| 78 | IPv6 forms of the session, route and SD-WAN tools | 3 | 5 | 3 | 4 | 5 | Next |

### Transformative

| Score | Capability | Value | CLI gap | Frequency | Feasibility | Safety | Horizon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 93 | Explain one connection: route, policy route, SD-WAN rule and session together | 5 | 5 | 5 | 3 | 5 | Next |
| 84 | Explain why a tunnel is down, from IKE and SA output | 5 | 4 | 4 | 3 | 5 | Next |
| 80 | Guided IKE debug with automatic cleanup | 5 | 5 | 4 | 2 | 2 | Later |
| 78 | Snapshot before and after a change | 5 | 4 | 3 | 3 | 4 | Later |
| 69 | Guided packet sniffer and flow trace | 5 | 3 | 4 | 2 | 2 | Later |
| 69 | Confirmed CLI-only operations, such as clearing matched sessions | 4 | 5 | 3 | 2 | 1 | Exploratory |

### Considered and left out

| Idea | Reason |
| --- | --- |
| SD-WAN health and BGP or OSPF monitors | The native GUI has them. The CLI-only parts are tools |
| Free-form command line | The native console exists, and it would remove the allowlist |
| Fleet view, polling and alerting | FortiManager, FortiAnalyzer and monitoring systems do this |
| Policy or VPN editing | Native GUI work |
| Saved credentials or a relay server | Creates a credential store |

## Adjacent tools

| Tool | What it covers | Lesson |
| --- | --- | --- |
| Native GUI | Broad monitoring, and packet capture and flow trace from 7.2 | Go where it stops |
| FortiManager, FortiAnalyzer, FortiMonitor | Many devices, logs and alerts | Stay with one device and one session |
| Prometheus exporter and Zabbix templates | Trends through API tokens | Do not poll |
| Pan(w)achrome for Palo Alto firewalls | Browser extension with live statistics | Users report breakage after upgrades. Test releases and say which ones |
| Upstream FortiGate WebUI Tools | The origin of FG-Magic | Launch reliability matters as much as features |

Fortinet's own pages could not be opened during this research. Claims about them come from search extracts.

## Risk register

| Risk | Likelihood | Impact | Response |
| --- | --- | --- | --- |
| A command or its output differs on a real device | High | Medium | Show original output, reject safely, collect evidence |
| FortiOS changes the private console endpoint | Medium | High | Fail with a clear message. REST views keep working |
| A command is heavy on a loaded device | Medium | Medium | Bounded commands, confirmed session filter, nothing runs by itself on the CLI tools page |
| Secrets appear in new output formats | Medium | High | Filter by label and shape, test every parser, keep CLI out of reports by default |
| The bookmark reaches its size limit | Medium | Medium | Build fails first. Pack the catalog, then the delivery decision |
| A distribution file is replaced | Low | High | Reproducible build now, signed releases next |
| One maintainer | Medium | High | Small modules, tests and this documentation |
| Confusion with a Fortinet product | Medium | Medium | State that FG-Magic is unofficial |

## Technical debt

| Debt | Effect | Plan |
| --- | --- | --- |
| No real-device evidence | Everything rests on simulation | Now |
| The CLI cannot change VDOM | Tools stop when the console opens elsewhere | Now |
| CI uses version tags for actions and unhashed Python packages | A changed dependency could reach CI | Now |
| Releases are not signed or tagged | Users cannot verify a file independently | Next |
| 7.6.8 and 7.6.9 fixtures run the script directly, not from a bookmark | Launch policy is covered only in Firefox | With the device checks |
| Large functions in `main.js` and `vpn.js` | Harder to change safely | Split when next touched |
| Legacy 0.2.6 script at the repository root | May be run by mistake | Move to the test fixtures |

[Architecture](architecture.md) · [Review of December 2026](research/engineering-review.md)
