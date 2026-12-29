// A synthetic management page over real TLS, cookies, CSP and WebSocket framing.
// It imitates the parts of the interface FG-Magic reads. It is not FortiOS and proves nothing about it.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'fgm-lab-'));
execFileSync(
  'openssl',
  ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=fgm-lab'].concat([
    '-keyout',
    join(dir, 'key.pem'),
    '-out',
    join(dir, 'cert.pem'),
  ]),
  { stdio: 'ignore' },
);
const tls = { key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) };
rmSync(dir, { recursive: true });

const log = [];
const signedIn = (req) => /(?:^|; )session=lab-session(?:;|$)/.test(req.headers.cookie || '');
const note = (req, kind) =>
  log.push({
    kind,
    path: req.url,
    cookie: signedIn(req),
    origin: req.headers.origin ?? null,
    site: req.headers['sec-fetch-site'] ?? null,
  });

// "strict" permits the page's own connections. "sealed" forbids every connection the page makes.
const policies = {
  strict: "default-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'",
  sealed: "default-src 'none'; script-src 'self'; connect-src 'none'; style-src 'none'",
};
// A hostile page script that wraps the APIs a bookmarklet shares with it.
const hook = `window.seen=[];const f=fetch;
window.fetch=(...a)=>{seen.push('fetch '+new URL(a[0],location).pathname);return f(...a)};
window.WebSocket=class extends WebSocket{constructor(u){super(u);seen.push('socket')}};
const s=Element.prototype.attachShadow;
Element.prototype.attachShadow=function(o){seen.push('shadow '+o.mode);return s.call(this,o)};`;

const data = {
  'monitor/system/status': {
    hostname: 'LAB',
    model_name: 'FortiGate',
    model: 'FGVM64',
    vdom_mode: 'no-vdom',
  },
  'monitor/firewall/local-in': {},
  'monitor/vpn/ipsec': [],
};
const server = createServer(tls, (req, res) => {
  const url = new URL(req.url, 'https://lab');
  const send = (code, type, body, headers = {}) => {
    res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', ...headers });
    res.end(body);
  };
  if (url.pathname === '/lab/log') return send(200, 'application/json', JSON.stringify(log));
  if (url.pathname === '/hook.js') return send(200, 'text/javascript', hook);
  if (url.pathname === '/ng/system')
    return send(
      200,
      'text/html',
      '<!doctype html><title>FortiGate - LAB</title><script src="/hook.js"></script><h1>Synthetic lab page</h1>',
      {
        'Content-Security-Policy': policies[url.searchParams.get('csp')] ?? policies.strict,
        'Set-Cookie': [
          'session=lab-session; Path=/; Secure; HttpOnly; SameSite=Strict',
          'ccsrftoken=%22lab%22; Path=/; Secure; SameSite=Strict',
        ],
      },
    );
  if (url.pathname === '/article')
    return send(200, 'text/html', '<!doctype html><title>Article</title><p>Unrelated');
  if (url.pathname.startsWith('/api/v2/')) {
    note(req, 'rest');
    if (!signedIn(req)) return send(401, 'application/json', '{}');
    const path = url.pathname.slice(8);
    const body = {
      status: 'success',
      version: 'v7.6.9',
      build: 3752,
      serial: 'FGVM000000000000',
      vdom: url.searchParams.get('vdom') || 'root',
      results: data[path] ?? [],
    };
    return send(200, 'application/json', JSON.stringify(body));
  }
  send(404, 'text/plain', 'Not found');
});

const frame = (text, opcode = 1) => {
  const body = Buffer.from(text);
  const head =
    body.length < 126
      ? [0x80 | opcode, body.length]
      : [0x80 | opcode, 126, body.length >> 8, body.length & 255];
  return Buffer.concat([Buffer.from(head), body]);
};
server.on('upgrade', (req, socket) => {
  note(req, 'socket');
  socket.on('error', () => {});
  if (!req.url.startsWith('/ws/cli/open') || !signedIn(req))
    return socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  const accept = createHash('sha1')
    .update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  socket.write(frame('LAB # ', 2));
  socket.on('data', (buf) => {
    // One short masked client frame per command is enough for this lab.
    if ((buf[0] & 15) === 8) return socket.end();
    const size = buf[1] & 127;
    const mask = buf.subarray(2, 6);
    const command = Buffer.from(buf.subarray(6, 6 + size).map((b, i) => b ^ mask[i % 4]))
      .toString()
      .trim();
    log.push({ kind: 'command', path: command });
    socket.write(frame(command + '\r\nVersion: synthetic lab\r\nLA', 2));
    socket.write(frame('B # ', 2));
  });
});
server.listen(Number(process.argv[2]) || 0, '127.0.0.1', () => {
  console.log(`https://127.0.0.1:${server.address().port}/ng/system`);
});
