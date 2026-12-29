# Security and privacy

## Reporting a suspected vulnerability

Keep vulnerability details out of public issues, pull requests and screenshots. Check **Security → Advisories** on this repository. If **Report a vulnerability** is available, use it to contact the maintainer privately.

If private reporting is unavailable, open a [blank issue](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=blank) titled **Private reporting channel requested**. Ask only for a private contact method. Do not include the affected component, environment, reproduction steps or evidence in the public thread. Wait for a maintainer to establish a private channel before sharing details.

See the [threat models](docs/architecture.md#what-is-protected-and-from-whom) for known limits. In private, describe the affected FG-Magic version, the impact, the minimum conditions and a safe reproduction using fictional data. Keep secrets and real appliance identifiers out of the report. For ordinary product problems, see [Support](SUPPORT.md).

## Running the bookmarklet

- Review the [source](src) and use a trusted copy of the bookmarklet. JavaScript in a management tab runs with the permissions of your active session.
- Use HTTPS and the least privilege required for the task. Leave browser and appliance protections enabled.
- Diagnostic reads use the management origin and the existing session. The bookmarklet has no remote updater or persistent credential store. CLI commands come from a [fixed list](src/catalog.js) and run one at a time. Inputs accept a single address, host name, port or interface name.
- **Ping** and **Traceroute** send traffic from the FortiGate. Other CLI tools only read.
- State-changing operations require confirmation. Review [IPsec operation risks](docs/ipsec.md#before-changing-state) before use. An interrupted operation may still have reached the device.

## Sharing evidence

Use short, synthetic examples. Remove addresses, URLs, hostnames, serials, usernames, customer names, tunnel and VDOM names, peer identities, cookies, CSRF tokens and other secrets. Do not share configuration exports, network captures, HAR files or complete CLI or console output. Automatic filtering and the built-in **Report** are best effort. Review the title, text and attachments before posting.
