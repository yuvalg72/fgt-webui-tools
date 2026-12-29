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
export function redact(s) {
  return s
    .split('\n')
    .map((line) =>
      /\b(?:psksecret\w*|password\w*|passwd|private[-_ ]?key|secret|authpwd|privpwd|key|sk_[a-z]+)\b/i.test(
        line,
      ) || /\bENC\s+\S+/.test(line)
        ? '[sensitive line hidden]'
        : line,
    )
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
    if (!allowed.has(command) && !isNamed(command))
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
          return finish('CLI context does not confirm this VDOM. Tunnel diagnostics stopped.');
        if (isNamed(cmd) && !this.hint)
          return finish('CLI prompt was not confirmed. Tunnel diagnostics stopped.');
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
        const t = clean(text);
        const tail = prompt(t, this.hostname);
        if (!tail) return;
        this.hint = tail;
        if (!sent) {
          send();
          return;
        }
        let body = t.slice(0, tail.index).replace(/\0/g, '').trim();
        if (!body) return;
        if (body.startsWith(cmd)) body = body.slice(cmd.length).trim();
        if (!body) body = 'Command completed without output.';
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
        this.timeout,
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
export function parseOutput(cmd, body) {
  const rows = [];
  for (const raw of body.split('\n')) {
    const line = raw.trim();
    if (commands.system.includes(cmd)) {
      const i = line.indexOf(':');
      if (i > 0) rows.push({ Property: line.slice(0, i).trim(), Value: line.slice(i + 1).trim() });
    } else if (cmd === commands.arp[0]) {
      const m = /^(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(.+)$/.exec(line);
      if (m) rows.push({ Address: m[1], 'Age (min)': m[2], MAC: m[3], Interface: m[4] });
    } else if (cmd === commands.arp[1]) {
      const ip = line.match(/\b\d+\.\d+\.\d+\.\d+\b/);
      if (ip) {
        const row = Object.fromEntries([...line.matchAll(/(\w+)=([^\s]+)/g)].map((m) => [m[1], m[2]]));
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
