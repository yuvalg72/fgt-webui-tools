import test from 'node:test';
import assert from 'node:assert/strict';
import { compose, sanitizer } from '../src/report.js';

const base = { title: 'IPsec tunnels', version: '0.0.0', firmware: 'v7.6.9 build 3752', checks: [] };
const section = (over) => ({ title: 'Data', notes: [], tables: [], commands: [], ...over });

test('replace identifiers consistently and keep states, counters and masks', () => {
  const s = sanitizer([['device', 'EDGE-01']]);
  assert.equal(s.cell('Profile / session', 'Customer-HQ'), 'profile-session-1');
  assert.equal(s.cell('Name', 'customer-hq'), 'profile-session-1');
  assert.equal(s.cell('Name', 'Other'), 'name-1');
  for (const v of ['Up', '1 up · 2 down', '1.25 MB', '42', '—', 'accept', 'root', 'HTTPS'])
    assert.equal(s.cell('Name', v), v);
  assert.equal(s.cell('Source', 'all, Payroll servers, all'), 'all, source-1, all');
  const text = s.text(
    'EDGE-01 10.1.2.3/24 203.0.113.9:500 255.255.255.0 0.0.0.0 2001:db8::7 00:11:22:33:44:55 ' +
      'FGVM000000000000 user@corp.example vpn.corp.example at 12:34:56 Customer-HQ',
  );
  assert.equal(
    text,
    'device-1 private-ip-1/24 public-ip-1:500 255.255.255.0 0.0.0.0 ipv6-1 mac-1 ' +
      'serial-1 account-1 host-1 at 12:34:56 profile-session-1',
  );
  assert.equal(s.text('10.1.2.3 and 10.1.2.4'), 'private-ip-1 and private-ip-2');
});

test('unknown columns are hidden by default', () => {
  const s = sanitizer();
  assert.equal(s.cell('Some new field', 'Acme merger'), 'some-new-field-1');
  assert.equal(s.cell('Comments', 'call Dana'), 'comments-1');
  assert.equal(s.cell('Member / gateway', '192.0.2.7'), 'public-ip-1');
  assert.equal(s.cell('Gateway', 'Dana 192.0.2.7:4500'), 'gateway-1');
  assert.equal(s.cell('Gateway', '1,234.5 MB'), '1,234.5 MB');
});

test('names found in tables are hidden in commands, notes and optional CLI output', () => {
  const input = {
    ...base,
    identifiers: [['vdom', 'tenant-A']],
    checks: [['REST VDOM', 'tenant-A']],
    sections: [
      section({
        notes: ['Branch is locked in tenant-A'],
        commands: [
          {
            name: 'get vpn ike gateway Branch',
            status: 'Received',
            output: 'name: Branch\npeer 192.0.2.7',
          },
        ],
      }),
      section({ tables: [{ columns: ['Name', 'Status'], rows: [['Branch', 'Up']] }] }),
    ],
  };
  const short = compose(input, false);
  assert.ok(!/Branch|tenant-A|192\.0\.2\.7|peer/.test(short), short);
  assert.ok(short.includes('| name-1 | Up |') && short.includes('get vpn ike gateway name-1'));
  const full = compose(input, true);
  assert.ok(!/Branch|tenant-A|192\.0\.2\.7/.test(full), full);
  assert.ok(full.includes('peer public-ip-1'));
});

test('cell content cannot break out of a table or code block', () => {
  const out = compose(
    {
      ...base,
      sections: [
        section({
          tables: [{ columns: ['Status'], rows: [['a | b\n# c']] }],
          commands: [{ name: 'x', status: 'Received', output: '```\n# heading' }],
        }),
      ],
    },
    true,
  );
  assert.ok(out.includes('| a \\| b # c |'));
  assert.equal(out.match(/^```/gm).length, 2);
});
