import { object } from './api.js';
import { commands } from './cli.js';
import { el, grid, display, card, commandList, note, badge, facts, fill, warnings } from './view.js';

export function system(ctx, panel) {
  const info = ctx.info || {},
    r = info.results || {};
  panel.append(
    facts([
      ['Hostname', r.hostname],
      ['FortiOS', info.version],
      ['Build', info.build],
      ['REST VDOM', ctx.scope || 'Session default'],
    ]),
  );
  if (ctx.error) panel.append(note(ctx.error, 'error'));
  panel.append(card('System diagnostics', commandList(ctx, commands.system)));
  const entries = [
    'model_name',
    'model_number',
    'model',
    'platform',
    'opmode',
    'timezone',
    'uptime',
    'virtual_domain',
    'ha_mode',
    'current_time',
  ];
  const values = entries.filter((k) => r[k] != null).map((k) => ({ Property: k, Value: r[k] }));
  if (values.length) panel.append(card('Device details', grid(values, { search: false })));
}
export function arp(ctx, panel) {
  panel.append(card('Neighbor diagnostics', commandList(ctx, commands.arp)));
}
function withPart(panel, title, loader) {
  const slot = el('div');
  panel.append(card(title, slot));
  return fill(slot, loader);
}
export function ntp(ctx, panel) {
  const part = (title, path, fn) =>
    withPart(panel, title, async () => {
      const d = await ctx.api.request(path);
      if (!object(d.results) && !Array.isArray(d.results)) throw Error('Unrecognized NTP data.');
      const result = fn(d.results);
      return ctx.scope && !d.vdom ? [note('Response did not confirm VDOM.'), result] : result;
    });
  const waiting = [
    part('Clock', 'monitor/system/time', (r) => {
      const t = Number(r.time);
      if (!Number.isFinite(t) || t <= 0) throw Error('Device clock unavailable.');
      return facts([
        ['Device time · UTC', new Date(t * (t < 1e12 ? 1000 : 1)).toISOString()],
        ['Reported timezone', r.timezone ?? r.tz],
      ]);
    }),
    part('NTP servers', 'monitor/system/ntp/status', (r) => {
      const list = Array.isArray(r) ? r : r.servers;
      if (!Array.isArray(list) || !list.every(object)) throw Error('Unknown server list format.');
      return grid(list, {
        columns: ['server', 'ip', 'version', 'reachable'],
        custom: true,
        render: { reachable: (x) => badge(x === true ? 'Reachable' : x === false ? 'Unreachable' : x) },
      });
    }),
    part('Configuration', 'cmdb/system/ntp', (r) => {
      if (!object(r)) throw Error('Expected an NTP configuration object.');
      return facts([
        ['Server mode', r['server-mode']],
        ['Sync', r.ntpsync],
        ['Type', r.type],
        ['Interval', r.syncinterval],
      ]);
    }),
  ];
  panel.append(card('Time diagnostics', commandList(ctx, commands.ntp)));
  return Promise.all(waiting);
}
const listView = async (ctx, path, opts, query = {}) => {
  const result = await ctx.api.list(path, query);
  return [...warnings(result, ctx.scope), grid(result.rows, opts)];
};
const ruleLabels = {
  policyid: 'ID',
  srcintf: 'From',
  dstintf: 'To',
  srcaddr: 'Source',
  dstaddr: 'Destination',
  logtraffic: 'Log',
  intf: 'Interface',
  service: 'Services',
  nat: 'NAT',
};
function ruleColumns() {
  const render = { status: badge, action: badge };
  for (const k of ['srcaddr', 'dstaddr', 'service']) {
    render[k] = (v, r) => (r[k + '-negate'] === 'enable' ? 'EXCEPT  ' : '') + display(v);
  }
  render.intf = (v, r) => display(v) + (r['ha-mgmt-intf-only'] === 'enable' ? ' · HA management' : '');
  return { custom: true, labels: ruleLabels, render };
}
export function firewall(ctx, panel) {
  return withPart(panel, 'Firewall policies', () =>
    listView(
      ctx,
      'cmdb/firewall/policy',
      {
        ...ruleColumns(),
        columns: [
          'policyid',
          'status',
          'name',
          'srcintf',
          'dstintf',
          'srcaddr',
          'dstaddr',
          'service',
          'action',
          'nat',
          'schedule',
          'logtraffic',
          'comments',
        ],
      },
      { datasource: 1 },
    ),
  );
}
function autoRules(x) {
  if (!object(x)) throw Error('Unexpected automatic policy format.');
  const rows = [];
  for (const [group, policies] of Object.entries(x)) {
    if (!Array.isArray(policies) || !policies.every(object))
      throw Error('Unknown automatic rule group.');
    for (const r of policies) {
      const fmt = (v, f) =>
        Array.isArray(v) ? v.map((x) => (object(x) ? f(x) : display(x))).join(', ') : display(v);
      rows.push({
        Group: group,
        From: display(r.from_zone),
        Source: fmt(r.source, (x) => (x.start && x.end ? x.start + ' – ' + x.end : display(x))),
        Services: fmt(r.services, (x) => {
          const a = x.dst_port_start,
            b = x.dst_port_end;
          return (
            display(x.proto_name ?? x.protocol) +
            (a != null ? ' ' + a + (b != null && b !== a ? '–' + b : '') : '')
          );
        }),
        Action: r.action,
      });
    }
  }
  return grid(rows, { render: { Action: badge } });
}
export function local(ctx, panel) {
  const waiting = ['', '6'].map((s) =>
    withPart(panel, 'Custom IPv' + (s || '4') + ' policies', () =>
      listView(ctx, 'cmdb/firewall/local-in-policy' + s, {
        ...ruleColumns(),
        columns: [
          'policyid',
          'status',
          'intf',
          'srcaddr',
          'dstaddr',
          'service',
          'action',
          'schedule',
          'comments',
        ],
      }),
    ),
  );
  waiting.push(
    withPart(panel, 'Automatic local-in rules', async () => {
      const d = await ctx.api.request('monitor/firewall/local-in');
      const nodes = [autoRules(d.results)];
      if (ctx.scope && !d.vdom) nodes.unshift(note('Response did not confirm VDOM.'));
      if (d.limit_reached === true)
        nodes.unshift(note('Only part of the automatic rule list was returned.'));
      return nodes;
    }),
  );
  return Promise.all(waiting);
}
