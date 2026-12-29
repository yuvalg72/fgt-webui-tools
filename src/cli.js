import { filterActive, findTool, listSessions, showFilter } from './catalog.js';

export const commands = {
  system: ['get system status', 'get system global', 'get system settings'],
  arp: ['get system arp', 'diag ip arp list'],
  ntp: ['show system ntp', 'diag sys ntp status', 'diag sys dayst-info'],
  vpn: ['get vpn ipsec stats crypto'],
};
const allowed = new Set(Object.values(commands).flat());
const named = [
  'show vpn ipsec phase1-interface',
  'show vpn ipsec phase2-interface',
  'get vpn ike gateway',
  'get vpn ipsec tunnel name',
];
export function vpnCommand(i, name) {
  if (
    !named[i] ||
    typeof name !== 'string' ||
    !/^[a-zA-Z0-9_][a-zA-Z0-9_.: -]{0,78}$/.test(name) ||
    name !== name.trim()
  )
    return '';
  return named[i] + ' ' + (name.includes(' ') ? '"' + name + '"' : name);
}
function isNamed(cmd) {
  if (findTool(cmd)?.scoped) return true;
  return named.some(
    (p, i) =>
      cmd.startsWith(p + ' ') && vpnCommand(i, cmd.slice(p.length + 1).replace(/^"|"$/g, '')) === cmd,
  );
}
export function clean(s) {
  return s
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\r\n?/g, '\n')
    .replace(/[\x01-\x08\x0B-\x1F\x7F]/g, '');
}
export const secretWord =
  /\b(?:psksecret\w*|presharedkey|pass(?:word|wd|phrase|code)\w*|private[-_ ]?key|secret|(?:auth|priv)-?(?:pwd|passwd|password)|community|token|api[-_]?key|(?:enc|auth)key|key|sk_[a-z]+|skeyid\w*)\b/i;
// Tunnel output labels ESP keys only with the algorithm. Keep it and drop the rest of the line.
const keyMaterial = /^(\s*(?:enc|dec|auth|ah|esp)\s*[:=]\s*[\w-]+)\s+\S.*$/i;
const longHex = /\b(?:0x)?[\da-f]{32,}\b/gi;
export function redact(s) {
  let block = false;
  return s
    .split('\n')
    .map((line) => {
      const inside = block;
      if (/-----BEGIN [A-Z ]+-----/.test(line)) block = true;
      if (/-----END [A-Z ]+-----/.test(line)) block = false;
      if (inside || block || secretWord.test(line) || /\bENC\s+\S+/.test(line))
        return '[sensitive line hidden]';
      return line.replace(keyMaterial, '$1  [key hidden]').replace(longHex, '[key hidden]');
    })
    .join('\n');
}
export function prompt(s, hostname) {
  const m = /(?:^|[\n\0])([^\s\0#\$()]{1,128})(?:\s+\(([^()\n]{1,100})\))?[ \t]*[#$][ \t\0\n]*$/.exec(
    s,
  );
  return m && (!hostname || m[1] === hostname)
    ? { index: m.index, host: m[1], domain: m[2] || '' }
    : null;
}
// REST can report root on a device whose CLI shows just "hostname #".
export function vdomMode(...values) {
  let disabled = false;
  for (const value of values) {
    const mode = String(value ?? '')
      .trim()
      .toLowerCase();
    if (/^(?:1|true|enable[d]?|multi(?:ple|-vdom)?|split(?:-task|-vdom)?)$/.test(mode))
      return 'enabled';
    if (/^(?:0|false|disable[d]?|no-vdom)$/.test(mode)) disabled = true;
  }
  return disabled ? 'disabled' : undefined;
}
export function scopeConflict(scope, domain, mode) {
  if (!scope) return false;
  if (domain) return domain !== scope;
  return scope !== 'root' || mode === 'enabled';
}

export class ConsoleQueue {
  constructor({
    hostname = '',
    scope = '',
    vdom = {},
    signal,
    timeout = 16000,
    state = () => {},
  } = {}) {
    Object.assign(this, { hostname, scope, vdom, signal, timeout, state });
    this.tail = Promise.resolve();
    signal?.addEventListener('abort', () => this.dispose(), { once: true });
  }
  run(command, signal) {
    if (!allowed.has(command) && !isNamed(command) && !findTool(command))
      return Promise.reject(Error('Command is not on the diagnostic list.'));
    const task = this.tail.then(() => this.exchange(command, signal));
    this.tail = task.catch(() => {});
    return task;
  }
  dispose() {
    this.disposed = true;
    this.cancel?.();
    this.drop();
  }
  drop() {
    const s = this.socket;
    this.socket = null;
    this.hint = null;
    this.filtered = false;
    if (s && s.readyState < 2) s.close();
  }
  async exchange(cmd, signal) {
    if (this.disposed || this.signal?.aborted || signal?.aborted) throw Error('CLI canceled');
    if (location.protocol !== 'https:') throw Error('Use the HTTPS management page for CLI.');
    if (!this.socket || this.socket.readyState !== 1) {
      this.state('Connecting');
      this.drop();
      const ws = new WebSocket('wss://' + location.host + '/ws/cli/open?cols=500&rows=500');
      this.socket = ws;
      ws.binaryType = 'arraybuffer';
      ws.addEventListener('close', () => {
        if (this.socket === ws) {
          this.hint = null;
          this.socket = null;
          this.filtered = false;
          this.state('Disconnected');
        }
      });
    }
    const ws = this.socket;
    return new Promise((resolve, reject) => {
      let text = '',
        sent = false,
        done = false,
        grace,
        processing = Promise.resolve();
      const decoder = new TextDecoder();
      const finish = (error, result) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        clearTimeout(grace);
        signal?.removeEventListener('abort', this.cancel);
        this.cancel = null;
        for (const [k, fn] of Object.entries(handlers)) ws.removeEventListener(k, fn);
        if (error) {
          this.drop();
          this.state('Closed');
          reject(Error(error));
        } else resolve(result);
      };
      const send = () => {
        if (done || sent) return;
        const context = this.hint?.domain;
        if (isNamed(cmd) && (!this.scope || scopeConflict(this.scope, context, this.vdom.mode)))
          return finish('CLI context does not confirm this VDOM. Scoped diagnostics stopped.');
        if (isNamed(cmd) && !this.hint)
          return finish('CLI prompt was not confirmed. Scoped diagnostics stopped.');
        // The filter is lost with the console session, so check it on this socket every time.
        if (cmd === listSessions && !this.filtered)
          return finish('The session filter was not confirmed. Sessions were not listed.');
        text = '';
        sent = true;
        try {
          ws.send(cmd + ' \n');
          this.state('Waiting for output');
        } catch {
          finish('CLI send failed.');
        }
      };
      const onOpen = () => {
        if (this.hint) send();
        else grace = setTimeout(send, isNamed(cmd) ? 2500 : 450);
      };
      const read = async (data) => {
        if (done) return;
        if (data instanceof Blob) data = await data.arrayBuffer();
        if (done) return;
        text += typeof data === 'string' ? data : decoder.decode(data, { stream: true });
        if (text.length > 2000000)
          return finish('Output exceeded the two-million-character limit. Use the native console.');
        // Look for a prompt at the end first. Rescanning all output on every frame is quadratic.
        if (!prompt(clean(text.slice(-1024)), this.hostname)) return;
        const t = clean(text);
        const tail = prompt(t, this.hostname);
        if (!tail) return;
        // The tool never switches VDOM, so a prompt naming another domain is only output.
        if (tail.domain && this.hint?.domain && tail.domain !== this.hint.domain) return;
        this.hint = tail;
        if (!sent) {
          send();
          return;
        }
        let body = t.slice(0, tail.index).replace(/\0/g, '').trim();
        if (!body) return;
        if (body.startsWith(cmd)) body = body.slice(cmd.length).trim();
        if (!body) body = 'Command completed without output.';
        if (cmd.startsWith(showFilter)) this.filtered = cmd === showFilter && filterActive(body);
        if (cmd === 'get system status' || cmd === 'get system global') {
          const mode = /^[ \t]*(?:Virtual domain configuration|vdom-mode)[ \t]*:[ \t]*(\S+)/im.exec(
            body,
          );
          this.vdom.mode = vdomMode(mode?.[1]) ?? this.vdom.mode;
        }
        this.state('Connected');
        finish(null, { body: redact(body), domain: tail.domain, host: tail.host });
      };
      const handlers = {
        open: onOpen,
        message: (e) => {
          processing = processing
            .then(() => read(e.data))
            .catch(() => finish('Could not decode CLI response.'));
        },
        close: () => finish('CLI connection closed.'),
        error: () => finish('CLI unavailable. Check the session and CLI permissions.'),
      };
      const timer = setTimeout(
        () => finish('CLI timeout. The prompt or transport may differ.'),
        // Probes wait for each unanswered hop.
        cmd.startsWith('execute ') ? Math.max(this.timeout, 90000) : this.timeout,
      );
      this.cancel = () => finish('CLI canceled');
      signal?.addEventListener('abort', this.cancel, { once: true });
      for (const [k, fn] of Object.entries(handlers)) ws.addEventListener(k, fn);
      if (ws.readyState === 1) onOpen();
    });
  }
}

const states = {
  0: 'NONE',
  1: 'INCOMPLETE',
  2: 'REACHABLE',
  4: 'STALE',
  8: 'DELAY',
  16: 'PROBE',
  32: 'FAILED',
  64: 'NOARP',
  128: 'PERMANENT',
};
const pairs = (line) =>
  Object.fromEntries([...line.matchAll(/([\w-]+)=(\S+)/g)].map((m) => [m[1], m[2]]));
function parseSessions(body) {
  return body
    .split(/^(?=session info:)/m)
    .filter((block) => block.startsWith('session info:'))
    .map((block) => {
      const all = pairs(block),
        // The first tuple is the original direction. The last bracket is the translated address.
        [, from, to, nat] = /dir=org \S+ (\S+?)->([^\s(]+)(?:\(([^)]*)\))?/.exec(block) || [],
        [, sent] = /org=(\d+)/.exec(block) || [],
        [, received] = /reply=(\d+)/.exec(block) || [];
      return {
        Protocol: { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }[all.proto] || all.proto,
        Source: from,
        Destination: to,
        'Translated to': /^0\.0\.0\.0:0$/.test(nat) ? '' : nat,
        Policy: all.policy_id,
        'SD-WAN rule': all.sdwan_service_id,
        'Bytes sent': sent,
        'Bytes received': received,
        'Age (s)': all.duration,
        'Expires (s)': all.expire,
      };
    });
}
// Each pattern describes one whole line. Text that does not match stays in the original output.
const tables = [
  [
    /^get router info bgp summary$/,
    /^(\d+(?:\.\d+){3})\s+\d\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s+(\S+)\s+(\S+)$/,
    ['Neighbor', 'Remote AS', 'Messages in', 'Messages out', 'Up / down for', 'State / prefixes'],
  ],
  [
    /^diagnose sys top /,
    /^(\S+)\s+(\d+)\s+([A-Z](?:\s+[<N])?)\s+([\d.]+)\s+([\d.]+)(?:\s+(\d+))?$/,
    ['Process', 'PID', 'State', 'CPU %', 'Memory %', 'Core'],
  ],
  [
    /^get vpn ipsec tunnel summary$/,
    /^'(.+)' (\S+)\s+selectors\(total,up\): (\d+)\/(\d+)\s+rx\(pkt,err\): (\d+)\/(\d+)\s+tx\(pkt,err\): (\d+)\/(\d+)$/,
    [
      'Tunnel',
      'Peer',
      'Selectors',
      'Selectors up',
      'Packets in',
      'Errors in',
      'Packets out',
      'Errors out',
    ],
  ],
];
export function parseOutput(cmd, body) {
  if (cmd === listSessions) return parseSessions(body);
  const table = tables.find(([name]) => name.test(cmd));
  const rows = [];
  let check;
  for (const raw of body.split('\n')) {
    const line = raw.trim();
    if (table) {
      const m = table[1].exec(line);
      if (m) rows.push(Object.fromEntries(table[2].map((key, i) => [key, m[i + 1]])));
    } else if (cmd === 'diagnose sys sdwan health-check status') {
      check = /^Health Check\((.+)\):/.exec(line)?.[1] ?? check;
      const [, member] = /^Seq\((.+?)\): state\(/.exec(line) || [];
      const value = Object.fromEntries(
        [...line.matchAll(/([\w-]+)\(([^()]*)\)/g)].map((m) => [m[1], m[2]]),
      );
      if (member)
        rows.push({
          'Health check': check,
          Member: member,
          State: value.state,
          Loss: value['packet-loss'],
          'Latency (ms)': value.latency,
          'Jitter (ms)': value.jitter,
          'SLA map': /sla_map=(\S+)/.exec(line)?.[1],
        });
    } else if (commands.system.includes(cmd)) {
      const i = line.indexOf(':');
      if (i > 0) rows.push({ Property: line.slice(0, i).trim(), Value: line.slice(i + 1).trim() });
    } else if (cmd === commands.arp[0]) {
      const m = /^(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(.+)$/.exec(line);
      if (m) rows.push({ Address: m[1], 'Age (min)': m[2], MAC: m[3], Interface: m[4] });
    } else if (cmd === commands.arp[1]) {
      const ip = line.match(/\b\d+\.\d+\.\d+\.\d+\b/);
      if (ip) {
        const row = pairs(line);
        rows.push({
          Address: ip[0],
          Interface: row.ifname || row.dev,
          MAC: line.match(/(?:[\da-f]{2}:){5}[\da-f]{2}/i)?.[0],
          State: states[parseInt(row.state, 16)] || row.state,
          Use: row.use,
          Confirm: row.confirm,
          Update: row.update,
          Ref: row.ref,
        });
      }
    } else if (cmd === commands.vpn[0]) {
      const m = /^([\w-]+):\s+(\d+)\s+(\d+)$/.exec(line);
      if (m)
        rows.push({ Algorithm: m[1], 'Encrypted / generated': m[2], 'Decrypted / validated': m[3] });
    }
  }
  return rows;
}
