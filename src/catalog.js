// The one list of CLI tools. It draws the page and is also the allowlist for the console.
// A placeholder accepts only its own pattern, so a value can never add a word or a second command.
const octet = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const kinds = {
  ip: ['IPv4 address', `${octet}(?:\\.${octet}){3}`],
  host: ['IPv4 address or host name', '[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}'],
  name: ['Interface or tunnel name', '[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,34}'],
  port: ['Destination port', '[1-9]\\d{0,4}'],
};
// Each entry is [question, command, note]. "!" marks a device-wide command that has no VDOM.
export const catalog = {
  Performance: [
    ['CPU, memory and uptime', '!get system performance status'],
    ['Busiest processes', '!diagnose sys top 1 30 1', 'One sample of 30 processes'],
    ['Conserve mode', '!diagnose hardware sysinfo conserve', 'State and memory thresholds'],
    ['Memory breakdown', '!diagnose hardware sysinfo memory'],
    ['Crash log', '!diagnose debug crashlog read', 'Process crashes and conserve events'],
    ['Temperature, fans and power', '!execute sensor list', 'Hardware models only'],
    ['Firmware partitions', '!diagnose sys flash list'],
    ['Engine and signature versions', '!diagnose autoupdate versions'],
    ['FortiGuard servers', '!diagnose debug rating', 'Round trip and lost requests'],
  ],
  Sessions: [
    ['Find sessions', '', 'NAT, policy, traffic and SD-WAN rule for each match'],
    ['Session table statistics', '!diagnose sys session stat', 'Clashes, drops and memory tension'],
    ['IP pool use', 'diagnose firewall ippool-all stats'],
    ['Traffic shapers', 'diagnose firewall shaper traffic-shaper list', 'Current rate and drops'],
    ['Per-IP shapers', 'diagnose firewall shaper per-ip-shaper list'],
    ['Resolved FQDN objects', 'diagnose firewall fqdn list-all'],
  ],
  Routing: [
    ['Which route is used?', 'get router info routing-table details {ip}'],
    ['All candidate routes', 'get router info routing-table database', 'Includes inactive routes'],
    ['Policy routes', 'diagnose firewall proute list', 'Includes routes made by SD-WAN and ISDB'],
    ['Kernel routes', 'get router info kernel', 'What the kernel forwards with'],
    ['BGP summary', 'get router info bgp summary'],
    ['BGP neighbor detail', 'get router info bgp neighbors {ip}'],
    ['BGP routes sent', 'get router info bgp neighbors {ip} advertised-routes'],
    [
      'BGP routes received',
      'get router info bgp neighbors {ip} received-routes',
      'Needs soft-reconfiguration on the neighbor',
    ],
    ['OSPF neighbors', 'get router info ospf neighbor'],
    ['OSPF interfaces', 'get router info ospf interface'],
    ['OSPF database', 'get router info ospf database brief'],
  ],
  'SD-WAN': [
    ['Link health', 'diagnose sys sdwan health-check status', 'Loss, latency, jitter and SLA map'],
    ['Members', 'diagnose sys sdwan member'],
    ['Why a rule picks a link', 'diagnose sys sdwan service4', 'Member order for each rule'],
    ['SLA history', 'diagnose sys sdwan intf-sla-log {name}'],
  ],
  VPN: [
    ['Tunnel summary', 'get vpn ipsec tunnel summary', 'Selectors, packets and errors'],
    ['IKE gateway', 'diagnose vpn ike gateway list name {name}', 'Keys are hidden'],
    ['Phase 2 SA and offload', 'diagnose vpn tunnel list name {name}', 'Keys are hidden'],
    ['Crypto engine use', '!diagnose vpn ipsec status', 'Hardware or software for each cipher'],
  ],
  Interfaces: [
    ['Port errors and drops', '!diagnose hardware deviceinfo nic {name}'],
    ['Kernel interface state', '!diagnose netlink interface list {name}'],
    ['LACP partner state', '!diagnose netlink aggregate name {name}'],
    ['Optical levels', '!get system interface transceiver'],
    ['LLDP neighbors', '!diagnose lldprx neighbor summary'],
  ],
  HA: [
    ['Cluster status', '!get system ha status', 'Includes why this unit is primary'],
    ['Compare checksums', '!diagnose sys ha checksum cluster'],
    ['Event history', '!diagnose sys ha history read'],
    ['Heartbeat and priority', '!diagnose sys ha dump-by vcluster'],
  ],
  Reachability: [
    ['Ping', 'execute ping {host}', 'Sends five packets from this FortiGate'],
    ['Traceroute', 'execute traceroute {host}', 'Sends probes. Can take 90 seconds'],
    ['DNS servers', '!diagnose test application dnsproxy 3', 'Configured servers and latency'],
  ],
};
export const listSessions = 'diagnose sys session list';
export const showFilter = 'diagnose sys session filter';
const sessionSteps = ['clear', 'src {ip}', 'dst {ip}', 'dport {port}'].map((s) => showFilter + ' ' + s);
const templates = [
  ...Object.values(catalog)
    .flat()
    .map(([, command]) => command)
    .filter(Boolean),
  ...sessionSteps,
  'diagnose sys sdwan service',
  showFilter,
  listSessions,
].map((template) => {
  const wide = template[0] === '!';
  const command = wide ? template.slice(1) : template;
  const pattern = command.replace(/\{(\w+)\}/g, (_, kind) => kinds[kind][1]);
  // Commands with a value answer about one VDOM, so the prompt must confirm it first.
  return {
    pattern: RegExp('^' + pattern + '$'),
    scoped: !wide && /\{|session (?:list|filter)/.test(command),
  };
});
export const findTool = (command) => templates.find((t) => t.pattern.test(command));
export const inputKind = (command) => /\{(\w+)\}/.exec(command)?.[1];
export const inputLabel = (kind) => kinds[kind][0];
export const validInput = (kind, value) => RegExp('^' + kinds[kind][1] + '$').test(value);

// FortiOS 7.4.4 split the SD-WAN rule command by address family.
export function toolCommand(template, value, version) {
  const kind = inputKind(template);
  if (kind && !validInput(kind, value)) return '';
  const [, major, minor, patch] = /^v?(\d+)\.(\d+)\.(\d+)/.exec(version) || [];
  const command = template.replace(/^!/, '').replace(/\{\w+\}/, () => value);
  return major * 1e6 + minor * 1e3 + +patch < 7004004
    ? command.replace(/service4$/, 'service')
    : command;
}
// The filter lives only in this console session. An address is required to keep the list small.
export function sessionCommands({ src, dst, port }) {
  if (!src && !dst) return [];
  const values = [
    ['src', 'ip', src],
    ['dst', 'ip', dst],
    ['dport', 'port', port],
  ].filter((x) => x[2]);
  if (values.some(([, kind, value]) => !validInput(kind, value)) || port > 65535) return [];
  return [
    showFilter + ' clear',
    ...values.map(([key, , value]) => `${showFilter} ${key} ${value}`),
    showFilter,
    listSessions,
  ];
}
// Listing without a filter would print the whole table of a busy firewall.
export const filterActive = (body) => /^\s*(?:source|dest) ip\s*:\s*\d/im.test(body);
