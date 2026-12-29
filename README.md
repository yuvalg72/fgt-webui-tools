<h1 align="center">FG-Magic</h1>

<p align="center"><strong>Run FortiGate diagnostics from the browser tab you already have open.</strong></p>

<p align="center">
  <a href="dist/FG-Magic-0.3.5.txt"><strong>Get FG-Magic 0.3.5</strong></a> &nbsp; · &nbsp;
  <a href="docs/getting-started.md">Install the bookmark</a> &nbsp; · &nbsp;
  <a href="CHANGELOG.md">What’s new</a>
</p>

FG-Magic adds six diagnostic views to the FortiGate WebUI. Check a neighbor, review firewall policies or inspect a VPN peer. Each view runs its checks automatically using your signed-in session. No browser extension, separate server or saved API token is required.

![FG-Magic distinguishes two simulated dial-up sessions sharing a gateway and shows the state of each IPsec phase](docs/images/dial-up.png)

## Find the right session before you act

Two peers can share a public IP and a Phase 1 profile. FG-Magic shows the member, port, selectors and traffic counters for each session. Inspect a peer or confirm a reset for the selected target.

[Explore IPsec tools](docs/ipsec.md) · [System, ARP, NTP and policy checks](docs/diagnostics.md)

**Experimental** · Targets FortiOS 7.2, 7.4 and 7.6. [Setup instructions](docs/getting-started.md) cover Chrome, Firefox, Edge, Safari and other browsers that allow JavaScript bookmarks. [Check test coverage](docs/verification.md). IPsec resets can interrupt traffic.

[Get help](SUPPORT.md) · [Report a bug](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=bug-report.yml) · [Request a feature](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=feature-request.yml) · [Contribute](CONTRIBUTING.md)

---

Maintained by [yuvalg72](https://github.com/yuvalg72). Forked from [fwsec/FortiGate WebUI Tools](https://github.com/fwsec/fgt-webui-tools) under the [GNU GPLv3](LICENSE).
