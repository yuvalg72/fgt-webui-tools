import test from 'node:test';
import assert from 'node:assert/strict';
import { fortiGateStatus } from '../src/launch.js';
import { client, readCookie, scopeOK, supported } from '../src/api.js';
import {
  ConsoleQueue,
  scopeConflict,
  vdomMode,
  prompt,
  vpnCommand,
  redact,
  parseOutput,
} from '../src/cli.js';
import { assess, phase2, perform, tunnelIdentity } from '../src/vpn.js';
globalThis.location = new URL('https://lab.invalid:10443/');
globalThis.document = { cookie: 'ccsrftoken="lab"' };
const answer = (data, code = 200) => new Response(JSON.stringify(data), { status: code });
test('supported releases and one explicit scope', () => {
  for (const v of ['v7.2.6', 'v7.4.4', '7.6.8', 'v7.6.9']) assert.ok(supported(v));
  assert.equal(supported('v7.60.2'), false);
  for (const s of ['*', 'foo,bar', 'global', '/?', ' root']) assert.equal(scopeOK(s), false);
  assert.ok(scopeOK('Lab-B'));
});
test('handle quoted and URL-encoded tokens, fail closed on ambiguity', () => {
  assert.equal(readCookie('foo=1; ccsrftoken_ab=%22A%3DB%22'), 'A=B');
  assert.equal(readCookie('ccsrftoken=A=B'), 'A=B');
  for (const s of ['', 'ccsrftoken=', 'x=1', 'ccsrftoken=%0A', 'ccsrftoken=a;ccsrftoken_x=b'])
    assert.throws(() => readCookie(s));
});
test('accept both CSRF cookie names and pick this port when several appliances share a name', () => {
  assert.equal(readCookie('ccsrf_token_443_ab12=%22N%22', '443'), 'N');
  const shared = 'ccsrf_token_443_ab=A; ccsrf_token_10443_cd=B';
  assert.equal(readCookie(shared, '10443'), 'B');
  assert.equal(readCookie(shared, '443'), 'A');
  assert.throws(() => readCookie(shared, '8443'));
  assert.throws(() => readCookie('ccsrf_token_443_a=A; ccsrf_token_443_b=B', '443'));
  assert.throws(() => readCookie('my_ccsrf_token=A', '443'));
});
test('page limits and observed VDOM', async () => {
  const offsets = [];
  globalThis.fetch = async (u) => {
    assert.equal(u.searchParams.get('vdom'), 'blue');
    const x = Number(u.searchParams.get('start'));
    offsets.push(x);
    return answer({ vdom: 'blue', results: [{ policyid: x + 1 }], limit_reached: !x, next_idx: 17 });
  };
  const r = await client({ scope: 'blue' }).list('cmdb/firewall/policy');
  assert.deepEqual(offsets, [0, 17]);
  assert.equal(r.rows.length, 2);
  assert.ok(r.scopeVerified);
  assert.deepEqual(r.notes, []);
});
test('partial page and loop detection', async () => {
  for (const kind of ['duplicate', 'failed', 'changed']) {
    let i = 0;
    globalThis.fetch = async () =>
      ++i === 2 && kind === 'failed'
        ? answer({}, 403)
        : answer({
            results: [{ policyid: 1 }],
            revision: kind === 'changed' ? String(i) : '1',
            limit_reached: true,
          });
    const r = await client().list('cmdb/firewall/policy');
    assert.equal(r.rows.length, 1);
    assert.equal(i, 2);
    assert.equal(r.notes.length, 1);
  }
});
test('wrong domain, invalid payload and permission errors stop a read', async () => {
  for (const make of [
    () => answer({ vdom: 'other', results: [] }),
    () => answer({ results: [], status: 'error' }),
    () => answer({}),
    () => answer({}, 401),
    () => answer({}, 403),
    () => answer({}, 404),
    () => new Response('<html>'),
  ]) {
    globalThis.fetch = async () => make();
    await assert.rejects(client({ scope: 'root' }).request('monitor/system/status'));
  }
});
test('read timeout and cancellation', async () => {
  globalThis.fetch = async (u, { signal }) =>
    new Promise((_, rej) => signal.addEventListener('abort', () => rej(Error('aborted'))));
  await assert.rejects(client({ timeout: 20 }).request('monitor/system/status'), /timed out/);
  await assert.rejects(
    client({ signal: AbortSignal.abort() }).request('monitor/system/status'),
    /closed/,
  );
});
test('phase state is unknown or empty when information is absent', () => {
  assert.equal(phase2([]), 'No selectors');
  assert.equal(phase2(null), 'Unknown');
  assert.equal(phase2([{}]), '0 up · 0 down · 1 unknown');
  assert.equal(phase2([{ status: 'down' }, { status: 'up' }]), '1 up · 1 down');
  assert.equal(phase2([{ status: 'up' }]), 'Up');
});
test('prompt, commands, redactions and parsers', () => {
  assert.equal(prompt('LAB (tenant-A) # ', 'LAB').domain, 'tenant-A');
  assert.equal(prompt('other # ', 'LAB'), null);
  assert.equal(prompt('\nLAB $ ', 'LAB').host, 'LAB');
  assert.equal(vpnCommand(2, 'Branch 1'), 'get vpn ike gateway "Branch 1"');
  for (const s of ['a\nb', 'a"b', 'foo;bar', 'a|b', '?', '']) assert.equal(vpnCommand(0, s), '');
  assert.ok(!redact('set psksecret ENC private\nset password secret').includes('private'));
  assert.equal(parseOutput('get system status', 'Some time: 12:34:56')[0].Value, '12:34:56');
  assert.equal(
    parseOutput(
      'diag ip arp list',
      'index=2 ifname=port1 192.0.2.1 00:11:22:33:44:55 state=00000002',
    )[0].State,
    'REACHABLE',
  );
});
test('hide ESP keys and complete PEM blocks while keeping the surrounding facts', () => {
  const key = '914dc5d092667ed436ea7f6efb867976';
  const text = redact(
    [
      'spi: 01e54b14',
      'enc:  aes-cb  ' + key,
      'auth: sha1  a81b019d4cdfda32ce51e6b01d0b1ea42a74adce',
      'enc: des 02e9d2aa01bb02cc',
      'enc: aes-gcm 9f86d081-884c7d65-9a2feaa0',
      'auth: sha256 0xAB12 cd34 ef56',
      'set community sample',
      'set auth-pwd sample',
      '-----BEGIN ENCRYPTED PRIVATE KEY-----',
      'MIIFDjBABgkqhkiG9w0BBQ0w',
      '-----END ENCRYPTED PRIVATE KEY-----',
      'set passphrase sample',
      'set keylife 86400',
    ].join('\n'),
  );
  assert.ok(!/914dc5|a81b01|02e9d2|MIIF|sample|9f86|cd34/.test(text), text);
  for (const kept of ['spi: 01e54b14', 'enc:  aes-cb  [key hidden]', 'sha1', 'set keylife 86400'])
    assert.ok(text.includes(kept), kept);
});
class FakeSocket extends EventTarget {
  static list = [];
  constructor(url) {
    super();
    this.url = url;
    this.readyState = 0;
    this.sent = [];
    FakeSocket.list.push(this);
    setTimeout(() => {
      if (this.readyState === 0) {
        this.readyState = 1;
        this.dispatchEvent(new Event('open'));
        this.recv('LAB (blue) # ');
      }
    }, 2);
  }
  recv(data) {
    this.dispatchEvent(new MessageEvent('message', { data }));
  }
  send(cmd) {
    this.sent.push(cmd.trim());
  }
  close() {
    this.readyState = 3;
    this.dispatchEvent(new Event('close'));
  }
}
globalThis.WebSocket = FakeSocket;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
test('wait for open, serialize output and decode fragments, blobs and text', async () => {
  const q = new ConsoleQueue({ hostname: 'LAB', scope: 'blue', timeout: 800 });
  const a = q.run('get system status'),
    b = q.run('get system global');
  await wait(25);
  const ws = FakeSocket.list.at(-1);
  assert.equal(ws.url, 'wss://lab.invalid:10443/ws/cli/open?cols=500&rows=500');
  assert.deepEqual(ws.sent, ['get system status']);
  const data = new TextEncoder().encode('get system status\0State: É\nLA');
  ws.recv(data.slice(0, -4).buffer);
  ws.recv(new Blob([data.slice(-4)]));
  ws.recv('B (blue) # ');
  assert.equal((await a).body, 'State: É');
  await wait(15);
  assert.deepEqual(ws.sent, ['get system status', 'get system global']);
  ws.recv('get system global\r\nLabel: online\r\nLAB (blue) $ ');
  assert.equal((await b).body, 'Label: online');
  q.dispose();
});
test('cancel queue, timeout and reconnect without resending a timed-out command', async () => {
  const q = new ConsoleQueue({ hostname: 'LAB', timeout: 75 });
  await assert.rejects(q.run('get system status'), /timeout/);
  const first = FakeSocket.list.at(-1);
  const next = q.run('get system global');
  await wait(14);
  const second = FakeSocket.list.at(-1);
  assert.notEqual(first, second);
  assert.deepEqual(second.sent, ['get system global']);
  second.recv('done\nLAB # ');
  await next;
  const third = q.run('get system settings');
  await wait(10);
  q.dispose();
  await assert.rejects(third, /canceled/);
});
test('closing details cancels only its queued reads and does not interrupt an inventory command', async () => {
  const q = new ConsoleQueue({ hostname: 'LAB', scope: 'blue', timeout: 500 });
  const dialog = new AbortController();
  const inventory = q.run('get vpn ipsec stats crypto');
  const queued = q.run(vpnCommand(2, 'Branch'), dialog.signal);
  await wait(20);
  const ws = FakeSocket.list.at(-1);
  dialog.abort();
  ws.recv('sha384: 2 3\nLAB (blue) # ');
  assert.equal((await inventory).body, 'sha384: 2 3');
  await assert.rejects(queued, /canceled/);
  assert.deepEqual(ws.sent, ['get vpn ipsec stats crypto']);
  assert.equal(ws.readyState, 1);
  q.dispose();
});
test('large fragmented output completes without rescanning every earlier frame', async () => {
  const q = new ConsoleQueue({ hostname: 'LAB', timeout: 8000 });
  const read = q.run('get system global');
  await wait(20);
  const ws = FakeSocket.list.at(-1);
  const chunk = 'label: LAB # not a prompt here\n'.repeat(120);
  const started = performance.now();
  for (let i = 0; i < 500; i++) ws.recv(chunk);
  ws.recv('last: line\nLAB # ');
  const { body } = await read;
  assert.ok(body.endsWith('last: line'));
  assert.equal(body.split('\n').length, 500 * 120 + 1);
  assert.ok(performance.now() - started < 1200);
  q.dispose();
});
test('a prompt for another domain inside output does not end a command or change scope', async () => {
  const q = new ConsoleQueue({ hostname: 'LAB', scope: 'blue', timeout: 400 });
  const read = q.run('get vpn ipsec stats crypto');
  await wait(20);
  const ws = FakeSocket.list.at(-1);
  ws.recv('sha256: 1 2\nLAB (red) # ');
  ws.recv('\nsha384: 3 4\nLAB (blue) # ');
  assert.match((await read).body, /sha256: 1 2[^]*sha384: 3 4/);
  assert.equal(q.hint.domain, 'blue');
  q.dispose();
});
test('a write without an answer is reported as an unknown outcome and is sent once', async () => {
  let posts = 0;
  globalThis.fetch = async (u, { signal }) => {
    posts++;
    return new Promise((_, rej) => signal.addEventListener('abort', () => rej(Error('aborted'))));
  };
  await assert.rejects(
    client({ scope: 'blue', timeout: 20 }).request('monitor/vpn/ipsec/tunnel_down', {}, {}),
    /may have applied/,
  );
  assert.equal(posts, 1);
  const [ctx] = operation([r], [r]);
  const { request } = ctx.api;
  ctx.api.request = async (path, ...rest) => {
    if (path.endsWith('tunnel_down')) throw Error('No answer.');
    return request(path, ...rest);
  };
  await assert.rejects(
    perform(ctx, r, p, 'phase2'),
    /No Up request was sent. The selector may be down/,
  );
});
test('block unlisted commands and wrong CLI scope', async () => {
  const q = new ConsoleQueue({ scope: 'red', timeout: 100 });
  await assert.rejects(q.run('unlisted'), /diagnostic list/);
  await assert.rejects(q.run(vpnCommand(2, 'Branch')), /context/);
  assert.deepEqual(FakeSocket.list.at(-1).sent, []);
  q.dispose();
});
const p = { p2name: 'S1', p2serial: 2, status: 'up' };
const r = { name: 'T1', connection_count: 1, proxyid: [p] };
function operation(before, after, verified = true) {
  let i = 0;
  const sent = [];
  return [
    {
      info: { version: 'v7.6.8' },
      scope: 'blue',
      api: {
        scope: 'blue',
        list: async () => ({ rows: ++i === 1 ? before : after, notes: [], scopeVerified: verified }),
        request: async (...args) => {
          if (args[0] === 'monitor/system/status')
            return { results: {}, version: 'v7.6.8', vdom: 'blue' };
          sent.push(args);
          return { status: 'success' };
        },
      },
    },
    sent,
  ];
}
test('no submission for stale, ambiguous or unverified tunnel', async () => {
  for (const [rows, verified] of [
    [[r, r], true],
    [[], true],
    [[{ ...r, proxyid: [{ ...p, status: 'down' }] }], true],
    [[r], false],
  ]) {
    const [ctx, sent] = operation(rows, [], verified);
    await assert.rejects(perform(ctx, r, p, 'down'));
    assert.equal(sent.length, 0);
  }
});
test('single submission plus outcome check for each operation', async () => {
  for (const op of ['down', 'up', 'clear', 'reset']) {
    const selector = { ...p, status: op === 'up' ? 'down' : 'up' };
    const row = { ...r, proxyid: [selector] };
    const [ctx, sent] = operation(
      [row],
      [
        {
          ...r,
          connection_count: 0,
          incoming_bytes: 0,
          outgoing_bytes: 0,
          proxyid: [{ ...selector, status: op }],
        },
      ],
    );
    const result = await perform(ctx, row, ['up', 'down'].includes(op) ? selector : null, op);
    assert.ok(result.confirmed);
    assert.equal(sent.length, 1);
  }
  const [ctx, sent] = operation([r], [r]);
  assert.equal((await perform(ctx, r, p, 'down')).confirmed, false);
  assert.equal(sent.length, 1);
});

function resetCase(sequence, changeDevice = false) {
  const events = [];
  let checks = 0;
  const ctx = {
    scope: 'blue',
    info: { version: 'v7.6.9', serial: 'a' },
    api: {
      scope: 'blue',
      request: async (path, query, payload) => {
        if (path === 'monitor/system/status') {
          checks++;
          events.push('identity');
          return {
            results: {},
            version: 'v7.6.9',
            vdom: 'blue',
            serial: changeDevice && checks > 1 ? 'b' : 'a',
          };
        }
        assert.deepEqual(payload, { p1name: 'T1', p2name: 'S1', p2serial: 2 });
        events.push(path.split('/').pop());
      },
      list: async () => {
        events.push('read');
        const entry = sequence.shift();
        assert.ok(entry, 'unexpected read');
        return {
          rows: [
            {
              ...r,
              proxyid: [
                { ...p, p2name: 'other' },
                { ...p, ...entry },
              ],
            },
          ],
          notes: [],
          scopeVerified: true,
        };
      },
    },
  };
  return [() => perform(ctx, r, p, 'phase2'), events];
}
test('reset reads back Down and rechecks the device and selector before one Up', async () => {
  const [run, events] = resetCase([{}, {}, { status: 'down' }, { status: 'down' }, {}]);
  assert.ok((await run()).confirmed);
  assert.deepEqual(events, [
    'identity',
    'read',
    'tunnel_down',
    'read',
    'read',
    'identity',
    'read',
    'tunnel_up',
    'read',
  ]);
});
test('a peer recovering between checks suppresses the second write', async () => {
  const [run, events] = resetCase([{}, { status: 'down' }, {}]);
  assert.ok((await run()).confirmed);
  assert.deepEqual(
    events.filter((e) => e.startsWith('tunnel_')),
    ['tunnel_down'],
  );
});
test('a changed device or selector after Down stops recovery and reports a partial reset', async () => {
  for (const [entry, changeDevice] of [
    [{}, true],
    [{ p2serial: 33 }, false],
    [{ proxy_dst: ['changed'] }, false],
  ]) {
    const [run, events] = resetCase(
      [{}, { status: 'down' }, { status: 'down', ...entry }],
      changeDevice,
    );
    await assert.rejects(run(), /Down verified.*may still be down/);
    assert.deepEqual(
      events.filter((e) => e.startsWith('tunnel_')),
      ['tunnel_down'],
    );
  }
});
test('an unverified Down never triggers Up or a repeated Down', async () => {
  for (const tail of [[{ status: 'unknown' }], [{}, {}, {}, {}]]) {
    const [run, events] = resetCase([{}, ...tail]);
    assert.equal((await run()).confirmed, false);
    assert.deepEqual(
      events.filter((e) => e.startsWith('tunnel_')),
      ['tunnel_down'],
    );
  }
});
test('inactive phases and mismatched operation targets cannot be reset', async () => {
  const inactive = { ...r, connection_count: 0, proxyid: [{ ...p, status: 'down' }] };
  for (const [sel, key] of [
    [p, 'phase2'],
    [null, 'phase2'],
    [p, 'clear'],
    [null, 'clear'],
  ]) {
    const [ctx, sent] = operation([inactive], [r]);
    await assert.rejects(perform(ctx, r, sel, key));
    assert.equal(sent.length, 0);
  }
});

test('use explicit parent names, preserve literal suffixes and keep zero indexes', () => {
  const plain = tunnelIdentity({ name: 'Lab_12', type: 'static' });
  assert.equal(plain.profile, 'Lab_12');
  assert.equal(plain.dialup, false);
  const id = tunnelIdentity({
    parent: 'Lab_12',
    name: 'Active',
    dialup_index: 0,
    peerid: 'Test-X',
    rgwy6: '2001:db8::1',
    rport: 4500,
  });
  assert.equal(id.profile, 'Lab_12');
  assert.equal(id.name, 'Active');
  assert.equal(id.index, '0');
  assert.equal(id.endpoint, '[2001:db8::1]:4500');
  assert.equal(id.member, 'Test-X');
  assert.equal(id.lock, '');
  const unknown = tunnelIdentity({ type: 'dynamic', name: 'Lab_12' });
  assert.equal(unknown.profile, '');
  assert.ok(unknown.lock);
});
test('protect a shared profile and reject reused sessions or a changed NAT endpoint', async () => {
  const live = {
    ...r,
    name: 'Lab_0',
    parent: 'Lab',
    username: 'Tester',
    rgwy: '192.0.2.12',
    rport: 48000,
    dialup_index: 0,
  };
  const parent = { ...r, name: 'Lab' };
  for (const [target, rows] of [
    [parent, [parent, live]],
    [live, [{ ...live, username: 'Other' }]],
    [live, [{ ...live, rport: 48001 }]],
    [live, [{ ...live, rgwy: '192.0.2.13' }]],
    [live, [{ ...live, dialup_index: 9 }]],
    [live, [{ ...live, parent: 'Other' }]],
    [live, [live, live]],
  ]) {
    const [ctx, sent] = operation(rows, rows);
    await assert.rejects(perform(ctx, target, null, 'clear'));
    assert.equal(sent.length, 0);
  }
});

test('default root can have a bare prompt, explicit scope mismatches always matter', () => {
  for (const mode of [undefined, 'disabled', 'enabled']) {
    assert.equal(scopeConflict('', '', mode), false);
    assert.equal(scopeConflict('root', '', mode), mode === 'enabled');
    assert.equal(scopeConflict('root', 'root', mode), false);
    assert.equal(scopeConflict('root', 'other', mode), true);
    assert.equal(scopeConflict('blue', '', mode), true);
    assert.equal(scopeConflict('blue', 'red', mode), true);
    assert.equal(scopeConflict('blue', 'blue', mode), false);
  }
});
test('mode indicators distinguish disabled, enabled and unreported VDOM modes', () => {
  for (const value of [false, 0, 'no-vdom', 'Disabled', 'disable'])
    assert.equal(vdomMode(value), 'disabled');
  for (const value of [true, 1, 'enable', 'multi-vdom', 'multiple', 'split-task', 'split-vdom'])
    assert.equal(vdomMode(value), 'enabled');
  assert.equal(vdomMode(undefined, 'root', null, 'unknown'), undefined);
  assert.equal(vdomMode('disabled', true), 'enabled');
});

test('launch accepts FortiGate model and VM identity without depending on a hostname', () => {
  const status = { status: 'success', version: 'v7.6.9', results: { model_name: 'FortiGate' } };
  assert.equal(fortiGateStatus(status), true);
  assert.equal(fortiGateStatus({ ...status, results: { model: 'FortiGate-VM64-KVM' } }), true);
  assert.equal(fortiGateStatus({ ...status, results: {}, serial: 'FGVM000000000000' }), true);
  assert.equal(
    fortiGateStatus({ ...status, results: { model_name: 'FortiManager' }, serial: 'FGVM000000000000' }),
    false,
  );
});
test('launch rejects failed and generic API responses', () => {
  const valid = { status: 'success', version: 'v7.4.4', results: { model_name: 'FortiGate' } };
  for (const update of [
    { status: 'error' },
    { status: null },
    { version: null },
    { version: 'invalid' },
    { results: [] },
    { results: null },
    { results: { hostname: 'FortiGate' } },
    { results: { model_name: 'FortiAnalyzer' } },
    { results: { model_name: 'FortiGateway' } },
    { results: { model_name: ['FortiGate'] } },
  ])
    assert.equal(fortiGateStatus({ ...valid, ...update }), false);
});

test('tunnel findings state only what the inventory supports', () => {
  const up = { p2name: 'A', status: 'up' },
    down = { p2name: 'B', status: 'down' };
  const say = (row, id = {}) =>
    assess({ connection_count: 1, proxyid: [up], ...row }, id).map((x) => x[0]);
  const io = (incoming_bytes, outgoing_bytes) => ({ incoming_bytes, outgoing_bytes });
  assert.match(say({ connection_count: 0 })[0], /Phase 1 is not connected/);
  assert.match(say({ connection_count: null })[0], /Undetermined/);
  assert.match(say({ proxyid: null })[0], /Undetermined/);
  assert.match(say({ proxyid: [] })[0], /no selector/);
  assert.deepEqual(say({ proxyid: [down], ...io(0, 9) }).length, 1);
  assert.match(say({ proxyid: [down] })[0], /every selector is down/);
  assert.match(say({ proxyid: [up, down], ...io(1, 1) })[0], /Some selectors are down · B/);
  assert.match(say(io(0, 9))[0], /none has returned/);
  assert.match(say(io(9, 0))[0], /none is sent/);
  assert.match(say(io(0, 0))[0], /no traffic counted/);
  assert.match(say(io(1, 2))[0], /both directions/);
  assert.deepEqual(say({}, { aggregate: true }), []);
});
