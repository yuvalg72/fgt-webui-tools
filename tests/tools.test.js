import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  catalog,
  filterActive,
  findTool,
  inputKind,
  listSessions,
  sessionCommands,
  toolCommand,
  validInput,
} from '../src/catalog.js';
import { ConsoleQueue, parseOutput } from '../src/cli.js';

const sample = { ip: '192.0.2.1', host: 'example.com', name: 'port1', port: '443' };
const entries = Object.values(catalog).flat();

test('every catalog command is accepted exactly as the page builds it', () => {
  for (const [title, template] of entries.filter((e) => e[1])) {
    for (const version of ['v7.2.6', 'v7.6.9', 'v8.0.0', undefined]) {
      const command = toolCommand(template, sample[inputKind(template)], version);
      assert.ok(command && !/[!{}]/.test(command), title);
      assert.ok(findTool(command), command);
    }
  }
});
test('the catalog only reads state', () => {
  const all = [...entries.map((e) => e[1]), ...sessionCommands({ src: '192.0.2.1' })].filter(Boolean);
  for (const command of all.map((c) => c.replace(/^!/, ''))) {
    assert.match(command, /^(?:get|diagnose|execute (?:ping|traceroute|sensor list)\b)/, command);
    // Clearing the console's own filter is the one permitted "clear".
    if (command !== 'diagnose sys session filter clear')
      assert.doesNotMatch(
        command,
        /\b(?:clear|flush|reset|delete|del|kill|restart|reboot|shutdown|recalculate|set|config|enable|disable|start|stop|update-now)\b/,
        command,
      );
    if (command.includes('test application'))
      assert.equal(command, 'diagnose test application dnsproxy 3');
  }
});
test('no value can add an option, a pipe or a second command', () => {
  for (const template of entries.map((e) => e[1]).filter((c) => inputKind(c))) {
    const kind = inputKind(template);
    for (const suffix of [
      '',
      ' x',
      '\nexit',
      '\r',
      '|grep',
      '; reboot',
      '?',
      '\t',
      '"',
      '#',
      '$',
      '\0',
    ])
      if (suffix || kind === 'port') {
        const value = sample[kind] + (suffix || 'x');
        assert.equal(toolCommand(template, value, 'v7.6.9'), '', JSON.stringify(value));
        const forged = template.replace(/^!/, '').replace(/\{\w+\}/, () => value);
        assert.ok(!findTool(forged) || forged === template, JSON.stringify(forged));
      }
    assert.equal(toolCommand(template, '', 'v7.6.9'), '');
    assert.equal(toolCommand(template, '-' + sample[kind], 'v7.6.9'), '');
  }
  for (const s of ['1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4', '1.2.3.4/24'])
    assert.ok(!validInput('ip', s), s);
  for (const command of [
    'diagnose sys session clear',
    'execute reboot',
    'execute ping',
    'config vdom',
    'get system status\nexit',
  ])
    assert.equal(findTool(command), undefined, command);
});
test('the SD-WAN rule command follows the reported release', () => {
  const last = (v) => toolCommand('diagnose sys sdwan service4', undefined, v).split(' ').at(-1);
  for (const v of ['v7.2.6', 'v7.4.3']) assert.equal(last(v), 'service');
  for (const v of ['v7.4.4', 'v7.6.9', 'v8.0.0', undefined]) assert.equal(last(v), 'service4');
});
test('a session search needs an address and a confirmed filter', () => {
  assert.deepEqual(sessionCommands({ port: '443' }), []);
  assert.deepEqual(sessionCommands({ src: '10.0.0.1', port: '65536' }), []);
  assert.deepEqual(sessionCommands({ src: '10.0.0.1', dst: 'x' }), []);
  const list = sessionCommands({ src: '10.0.0.1', dst: '192.0.2.1', port: '53' });
  assert.equal(list.at(-1), listSessions);
  for (const command of list) assert.ok(findTool(command)?.scoped, command);
  assert.ok(filterActive('session filter:\n\tvd: any\n\tsource ip: 10.0.0.1-10.0.0.1\n\tdest ip: any'));
  assert.ok(!filterActive('session filter:\n\tsource ip: any\n\tdest ip: any\n\tdest port: 53-53'));
});
test('a filter from a lost console session does not authorize a listing', async () => {
  const sockets = [];
  globalThis.location = new URL('https://lab.invalid/');
  globalThis.WebSocket = class extends EventTarget {
    constructor() {
      super();
      Object.assign(this, { readyState: 0, sent: [] });
      sockets.push(this);
      setTimeout(() => {
        this.readyState = 1;
        this.dispatchEvent(new Event('open'));
        this.say('LAB # ');
      });
    }
    say(data) {
      this.dispatchEvent(new MessageEvent('message', { data }));
    }
    send(line) {
      const command = line.trim();
      this.sent.push(command);
      const body =
        command === 'diagnose sys session filter'
          ? 'session filter:\n\tdest ip: 192.0.2.1-192.0.2.1'
          : '';
      setTimeout(() =>
        this.say(command + '\n' + (command === listSessions ? 'total session 0' : body) + '\nLAB # '),
      );
    }
    close() {
      this.readyState = 3;
      this.dispatchEvent(new Event('close'));
    }
  };
  const cli = new ConsoleQueue({ hostname: 'LAB', scope: 'root' });
  const [clear, dst, show, list] = sessionCommands({ dst: '192.0.2.1' });
  await assert.rejects(cli.run(list), /not confirmed/);
  for (const command of [clear, dst, show]) await cli.run(command);
  assert.match((await cli.run(list)).body, /total session 0/);
  sockets.at(-1).close();
  await assert.rejects(cli.run(list), /not confirmed/);
  assert.equal(sockets.flatMap((s) => s.sent).filter((c) => c === listSessions).length, 1);
  cli.dispose();
});
test('sessions become one row each', async () => {
  const body = await readFile(new URL('./fixtures/sessions.txt', import.meta.url), 'utf8');
  const rows = parseOutput(listSessions, body);
  assert.equal(rows.length, 2);
  assert.deepEqual(rows[0], {
    Protocol: 'TCP',
    Source: '10.1.1.5:51000',
    Destination: '198.51.100.20:443',
    'Translated to': '203.0.113.4:51000',
    Policy: '42',
    'SD-WAN rule': '3',
    'Bytes sent': '5120',
    'Bytes received': '88211',
    'Age (s)': '38',
    'Expires (s)': '3598',
  });
  assert.equal(rows[1]['Translated to'], '');
  assert.equal(rows[1]['SD-WAN rule'], undefined);
  assert.deepEqual(parseOutput(listSessions, 'total session 0'), []);
});
test('known line formats become tables and unknown text does not', () => {
  const one = (command, body) => parseOutput(command, body)[0];
  assert.deepEqual(
    one(
      'diagnose sys top 1 30 1',
      'Run Time:  1 days\nipsengine      231      S <     4.5     8.1    3',
    ),
    {
      Process: 'ipsengine',
      PID: '231',
      State: 'S <',
      'CPU %': '4.5',
      'Memory %': '8.1',
      Core: '3',
    },
  );
  const tunnel = one(
    'get vpn ipsec tunnel summary',
    "'HQ' 192.0.2.1:0  selectors(total,up): 2/1  rx(pkt,err): 10/0  tx(pkt,err): 9/4",
  );
  assert.deepEqual([tunnel.Tunnel, tunnel['Selectors up'], tunnel['Errors out']], ['HQ', '1', '4']);
  const health = one(
    'diagnose sys sdwan health-check status',
    'Health Check(Internet): \nSeq(1 wan1): state(alive), packet-loss(0.000%) latency(5.611), jitter(0.031), mos(4.404), bandwidth-up(9), sla_map=0x1',
  );
  assert.deepEqual(
    [health['Health check'], health.Member, health.State, health['SLA map']],
    ['Internet', '1 wan1', 'alive', '0x1'],
  );
  for (const command of [
    'get router info bgp summary',
    'diagnose sys top 1 30 1',
    'get vpn ipsec tunnel summary',
  ])
    assert.deepEqual(parseOutput(command, 'Something else entirely'), []);
});
test('the guide lists every tool and nothing else', async () => {
  const guide = await readFile(new URL('../docs/cli-tools.md', import.meta.url), 'utf8');
  const listed = [...guide.matchAll(/^\| (?!Tool |---)(.+?) \| `(.+?)` \|/gm)].map((m) => [m[1], m[2]]);
  assert.deepEqual(
    listed,
    entries.map(([title, command]) => [title, command.replace(/^!/, '') || listSessions]),
  );
});
