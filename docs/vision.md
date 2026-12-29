# Product vision

FG-Magic bridges the gap between the FortiGate GUI and the FortiOS CLI, whatever the FortiOS version.

The native GUI exposes only a fraction of what the CLI can do. Many administrative, diagnostic, troubleshooting and operational capabilities exist only as specific commands. Using them takes knowledge, exact syntax and repetitive manual work.

FG-Magic does not replicate what the native GUI already offers. It makes CLI-only capabilities available through an intuitive, efficient and interactive interface.

The [original project](https://github.com/fwsec/fgt-webui-tools) started this work. FG-Magic continues it.

## Does a feature belong here?

A proposal needs a yes to all four questions.

1. **Is it a CLI gap?** The answer needs a typed command today, or the GUI shows only part of it.
2. **Is it easier than typing?** It removes syntax to remember, several steps, or output that is hard to read.
3. **Is it safe to click?** Reads come from a fixed list. A change needs a named target, a confirmation and a check of the result.
4. **Does it survive a firmware upgrade?** It uses a command or endpoint that behaves alike across releases, or detects the difference and says so.

If the native GUI gains the same capability in every supported release, the feature becomes a candidate for removal.

## Applying the test to what exists

| View | CLI gap | Decision |
| --- | --- | --- |
| [CLI tools](cli-tools.md) | The purpose of the product | Grow |
| IPsec tunnels | Separate dial-up sessions, tunnel findings and key material kept out of view | Keep and deepen |
| ARP info | Kernel neighbor states | Keep |
| NTP info | Daemon state beside the configured servers | Keep |
| System info | Global and VDOM settings in one place | Keep. Prefer settings the GUI hides |
| Local-in policy | Automatic rules. Custom rules reached the GUI in 7.6 | Keep while 7.2 and 7.4 are supported |
| Firewall policy | Mostly in the GUI | Do not extend. Review with usage feedback |

SD-WAN and routing pages built on the REST API were removed before release for the same reason. Their CLI-only parts are now tools.

## What it will not become

- A free-form console. The native one exists, and an open command line would remove the main safety property.
- A central manager, log archive or alerting system.
- A place that stores administrator credentials or tokens, or sends device data elsewhere.

[Roadmap](roadmap.md) · [Architecture](architecture.md)
