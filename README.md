<h1 align="center">FG-Magic</h1>

<p align="center"><strong>The FortiGate CLI, one click away in the GUI you already have open.</strong></p>

<p align="center">
  <a href="dist/FG-Magic-0.4.0.txt"><strong>Get FG-Magic 0.4.0</strong></a> &nbsp; · &nbsp;
  <a href="docs/getting-started.md">Install the bookmark</a> &nbsp; · &nbsp;
  <a href="CHANGELOG.md">What’s new</a>
</p>

The FortiGate GUI exposes only a fraction of what the CLI can do. The rest takes commands you have to know, type and read line by line. FG-Magic gives those capabilities a graphical interface inside your signed-in session. No browser extension, separate server or saved API token is required.

![A search for sessions to one destination, with translation, policy and SD-WAN rule in a table](docs/images/cli-tools.png)

## Ask a question instead of typing a command

Which route will this address take? Which policy and SD-WAN rule did that session match? Why is the unit in conserve mode? **CLI tools** has 46 read-only answers for performance, sessions, routing, SD-WAN, VPN, interfaces, HA and reachability. Each one shows the exact command it runs.

[See every CLI tool](docs/cli-tools.md) · [Product vision](docs/vision.md) · [Roadmap](docs/roadmap.md)

## Find the right session before you act

Two peers can share a public IP and a Phase 1 profile. FG-Magic shows the member, port, selectors and traffic counters for each session. Inspect a peer or confirm a reset for the selected target.

![FG-Magic distinguishes two simulated dial-up sessions sharing a gateway and shows the state of each IPsec phase](docs/images/dial-up.png)

[Explore IPsec tools](docs/ipsec.md) · [System, ARP, NTP and policy checks](docs/diagnostics.md)

**Experimental** · Targets FortiOS 7.2, 7.4 and 7.6. Tested in simulation, not yet on real devices. [Setup instructions](docs/getting-started.md) cover Chrome, Firefox, Edge, Safari and other browsers that allow JavaScript bookmarks. [Check test coverage](docs/verification.md). IPsec resets can interrupt traffic.

[Get help](SUPPORT.md) · [Report a bug](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=bug-report.yml) · [Request a feature](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=feature-request.yml) · [Contribute](CONTRIBUTING.md)

---

Unofficial. Not affiliated with or endorsed by Fortinet. Maintained by [yuvalg72](https://github.com/yuvalg72). Forked from [fwsec/FortiGate WebUI Tools](https://github.com/fwsec/fgt-webui-tools) under the [GNU GPLv3](LICENSE).
