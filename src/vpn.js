import { object, VPN, STATUS, supported } from './api.js';
import { commands, vpnCommand } from './cli.js';
import {
  el,
  card,
  button,
  grid,
  commandList,
  details,
  display,
  note,
  badge,
  fill,
  warnings,
} from './view.js';

const actions = {
  up: ['Bring up', 'ipsec/tunnel_up', 'Starts negotiation for the selected Phase 2.'],
  down: ['Bring down', 'ipsec/tunnel_down', 'Can interrupt traffic on this selector.'],
  reset: ['Reset statistics', 'ipsec/tunnel_reset_stats', 'Clears the tunnel traffic counters.'],
  clear: [
    'Reset Phase 1',
    'ike/clear',
    'Clears IKE for this tunnel and interrupts all its selectors. Reconnection depends on FortiOS and the peer.',
  ],
  phase2: [
    'Reset Phase 2',
    null,
    'Takes only this selector down, then requests Up after verification. Traffic may be interrupted. Keep this tab open until recovery is verified.',
  ],
};
const list = (x) => (Array.isArray(x) ? x.filter(object) : []);
const validName = (x) =>
  typeof x === 'string' &&
  x.length <= 128 &&
  x.trim() === x &&
  x.length > 0 &&
  !/[\x00-\x1f\x7f]/.test(x);
const validSerial = (x) =>
  (typeof x === 'number' || (typeof x === 'string' && /^\d+$/.test(x))) &&
  Number.isSafeInteger(Number(x)) &&
  Number(x) >= 0;
export function phase2(v) {
  if (!Array.isArray(v)) return 'Unknown';
  if (!v.length) return 'No selectors';
  const up = v.filter((p) => p?.status === 'up').length,
    down = v.filter((p) => p?.status === 'down').length;
  if (up === v.length) return 'Up';
  if (down === v.length) return 'Down';
  return (
    up +
    ' up · ' +
    down +
    ' down' +
    (v.length - up - down ? ' · ' + (v.length - up - down) + ' unknown' : '')
  );
}
function bytes(n) {
  if (n == null || n === '' || !Number.isFinite(Number(n))) return '—';
  let v = Number(n),
    i = 0;
  while (v >= 1000 && i < 4) {
    v /= 1000;
    i++;
  }
  const x = el(
    'span',
    '',
    v.toLocaleString('en', { maximumFractionDigits: 2 }) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][i],
  );
  x.title = n + ' bytes';
  return x;
}
const count = (v) =>
  v == null || v === '' || !Number.isFinite(+v)
    ? 'Unknown'
    : +v > 0
      ? 'Up'
      : +v === 0
        ? 'Down'
        : 'Unknown';
function logLink(name, scope, title) {
  const u = new URL('/log/event-log', location.origin);
  u.searchParams.set('tab', 'logs');
  u.searchParams.set('type', 'vpn');
  if (scope) u.searchParams.set('vdom', scope);
  u.searchParams.set('filter', JSON.stringify({ vpntunnel: '= ' + name }));
  const a = el('a', '', title);
  a.href = u.href;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  return a;
}
// The monitor supplies a configured parent and a runtime name independently.
// Never reconstruct a profile by trimming a numeric suffix or grouping by address.
const identityKeys = [
  'parent',
  'type',
  'tun_id',
  'tun_id6',
  'dialup_index',
  'username',
  'peerid',
  'peer_id',
  'rgwy',
  'rgwy6',
  'rport',
];
export function tunnelIdentity(r, parents = new Map()) {
  const name = validName(r.name) ? r.name : '';
  const child = validName(r.parent) && r.parent !== name;
  const aggregate = !!name && parents.has(name);
  const indexed = validSerial(r.dialup_index);
  const dialup =
    child ||
    aggregate ||
    /^(dynamic|dial[-_ ]?up)$/i.test(r.type) ||
    (indexed && r.type !== 'static') ||
    (r.parent != null && r.parent !== '' && !validName(r.parent));
  const profile = child ? r.parent : aggregate || !dialup ? name : '';
  const member = [r.username, r.peerid, r.peer_id].find(validName) || '';
  const addr = [r.rgwy, r.rgwy6].find((x) => validName(x) && x !== '0.0.0.0' && x !== '::') || '';
  const port = validSerial(r.rport) && +r.rport > 0 && +r.rport <= 65535 ? String(r.rport) : '';
  const endpoint = addr && port ? (addr.includes(':') ? '[' + addr + ']' : addr) + ':' + port : addr;
  let lock = '';
  if (aggregate)
    lock = 'This is a shared Phase 1 profile. Select an individual session to make changes.';
  else if (dialup && !child)
    lock = 'The configured Phase 1 profile was not reported. This entry is read-only.';
  else if (child && (!name || (!member && !(addr && port))))
    lock = 'Peer details are insufficient to verify this session. This entry is read-only.';
  return {
    profile,
    name,
    child,
    aggregate,
    sessions: parents.get(name) || 0,
    dialup,
    member,
    endpoint,
    lock,
    index: dialup && indexed ? String(r.dialup_index) : '',
  };
}
// Conclusions use only the inventory row. Each one names what was observed and what to check next.
export function assess(r, id) {
  if (id.aggregate) return [];
  const phase1 = count(r.connection_count);
  if (phase1 === 'Unknown' || !Array.isArray(r.proxyid))
    return [['Undetermined. The inventory did not report both phases.', 'warn']];
  if (phase1 === 'Down')
    return [
      [
        'Phase 1 is not connected. Check that the peer is reachable, then compare IKE version, proposals and authentication on both sides.',
        'error',
      ],
    ];
  const selectors = list(r.proxyid);
  const down = selectors.filter((p) => p.status === 'down');
  const found = [];
  if (!selectors.length) found.push(['Phase 1 is connected but no selector was reported.', 'warn']);
  else if (down.length === selectors.length)
    found.push([
      'Phase 1 is connected but every selector is down. Compare selectors, Phase 2 proposals and PFS with the peer.',
      'error',
    ]);
  else if (down.length)
    found.push([
      'Some selectors are down · ' +
        down.map((p) => display(p.p2name)).join(', ') +
        '. Compare them with the peer.',
      'warn',
    ]);
  if (down.length === selectors.length || r.incoming_bytes == null || r.outgoing_bytes == null)
    return found;
  const inbound = Number(r.incoming_bytes),
    outbound = Number(r.outgoing_bytes);
  if (outbound > 0 && inbound === 0)
    found.push([
      'Traffic is sent but none has returned. Check the remote route and policy, and whether ESP or UDP 4500 is filtered.',
      'warn',
    ]);
  else if (inbound > 0 && outbound === 0)
    found.push([
      'Traffic arrives but none is sent. Check the local route and policy toward the peer.',
      'warn',
    ]);
  else if (inbound === 0 && outbound === 0)
    found.push([
      'Connected with no traffic counted. Check the local route and policy, or send a test packet.',
      'warn',
    ]);
  return found.length
    ? found
    : [['Both phases are up and traffic was counted in both directions.', 'ok']];
}
function parentNames(rows) {
  const parents = new Map();
  for (const r of rows) {
    if (validName(r.parent) && r.parent !== r.name)
      parents.set(r.parent, (parents.get(r.parent) || 0) + 1);
  }
  return parents;
}
function sessionLabel(id) {
  if (id.aggregate) return 'Shared profile';
  return 'Session' + (id.index ? ' #' + id.index : '') + ' · ' + display(id.name);
}
function identityFacts(id) {
  if (!id.dialup || id.aggregate) return null;
  const fields = [
    ['Phase 1 profile', id.profile || 'Unconfirmed'],
    ['Session' + (id.index ? ' #' + id.index : ''), id.name],
    ['Member / Peer ID', id.member],
    ['Remote gateway', id.endpoint],
  ];
  return el(
    'div',
    'identity-facts',
    fields.map(([label, value]) =>
      el('div', '', el('small', '', label), el('strong', '', display(value))),
    ),
  );
}
function stacked(primary, secondary) {
  return el('div', 'stacked', primary, secondary ? el('small', '', secondary) : null);
}
function match(snapshot, r, p) {
  if (!snapshot.scopeVerified || snapshot.notes.length)
    throw Error('A complete, VDOM-confirmed inventory is required.');
  const same = snapshot.rows.filter((x) => x.name === r.name);
  if (!validName(r.name) || same.length !== 1 || identityKeys.some((k) => same[0][k] !== r[k]))
    throw Error('Tunnel missing, changed or ambiguous. Refresh the inventory.');
  const { lock } = tunnelIdentity(same[0], parentNames(snapshot.rows));
  if (lock) throw Error(lock);
  if (!p) return same[0];
  const selectors = list(same[0].proxyid).filter(
    (x) =>
      x.p2name === p.p2name && Number(x.p2serial) === Number(p.p2serial) && validSerial(x.p2serial),
  );
  if (
    !validName(p.p2name) ||
    !validSerial(p.p2serial) ||
    selectors.length !== 1 ||
    JSON.stringify(selectors[0].proxy_src) !== JSON.stringify(p.proxy_src) ||
    JSON.stringify(selectors[0].proxy_dst) !== JSON.stringify(p.proxy_dst)
  )
    throw Error('Selector is missing or ambiguous.');
  return selectors[0];
}
function requireIdentity(info, fresh, scope) {
  if (
    !object(fresh.results) ||
    fresh.version !== info.version ||
    ['serial', 'build'].some((k) => info[k] != null && fresh[k] !== info[k]) ||
    (info.results?.hostname && fresh.results.hostname !== info.results.hostname) ||
    (fresh.vdom != null && fresh.vdom !== scope)
  )
    throw Error('Device identity, build or scope changed. Refresh and verify the session.');
}

export async function perform(ctx, r, p, action) {
  const { api, scope, info } = ctx;
  if (
    !Object.hasOwn(actions, action) ||
    !scope ||
    scope !== api.scope ||
    !supported(info?.version) ||
    location.protocol !== 'https:'
  )
    throw Error('Unsupported version, scope or connection.');
  const cycle = action === 'phase2';
  if ((cycle || action === 'up' || action === 'down') !== !!p) throw Error('Invalid action target.');
  let sample;
  const active = () => {
    if (api.signal?.aborted || ctx.signal?.aborted) throw Error('Canceled.');
  };
  async function readTarget() {
    active();
    sample = await api.list(VPN);
    if (sample.version && sample.version !== info.version) throw Error('Firmware changed.');
    return match(sample, r, p);
  }
  async function preflight() {
    active();
    requireIdentity(info, await api.request(STATUS), scope);
    return readTarget();
  }
  const current = await preflight();
  if (p && (current.status !== p.status || current.status !== (action === 'up' ? 'down' : 'up')))
    throw Error('Selector state changed. Review the latest state.');
  if (action === 'clear' && count(current.connection_count) !== 'Up')
    throw Error('Phase 1 is no longer active.');
  const payload = p
    ? { p1name: r.name, p2name: p.p2name, p2serial: Number(p.p2serial) }
    : action === 'clear'
      ? { mkey: r.name }
      : { p1name: r.name };
  const send = (step) => {
    active();
    return api.request('monitor/vpn/' + actions[step][1], {}, payload);
  };
  const result = (confirmed, message) => ({ sample, confirmed, message });

  if (cycle) {
    // Poll only reads. Each write has exactly one call site and a fresh, scoped preflight.
    const observe = async (status) => {
      for (const ms of [0, 350, 800, 1500]) {
        if (ms) await new Promise((resolve) => setTimeout(resolve, ms));
        const state = (await readTarget()).status;
        if (state === status) return true;
        if (state !== 'up' && state !== 'down') break;
      }
      return false;
    };
    ctx.reportAction?.('Reset Phase 2 · ' + p.p2name + ' · Waiting for Down…', 'info');
    try {
      await send('down');
    } catch (e) {
      throw Error(e.message + ' No Up request was sent. The selector may be down.');
    }
    let down = false;
    try {
      down = await observe('down');
      if (!down)
        return result(
          false,
          'Down was not verified. No Up request was sent. Check the selector in the native monitor.',
        );
      ctx.reportAction?.(
        'Reset Phase 2 · ' + p.p2name + ' · Down verified. Checking recovery…',
        'info',
      );
      const next = await preflight();
      if (next.status === 'up')
        return result(true, 'Verified Down, then Up. The selector recovered independently.');
      if (next.status !== 'down') throw Error('Selector state is unknown.');
      await send('up');
      if (await observe('up')) return result(true, 'Verified Phase 2 transition · Up → Down → Up.');
      return result(
        false,
        'Down verified. Up is unverified. Traffic may still be interrupted. Check the native monitor.',
      );
    } catch (e) {
      throw Error(
        (down ? 'Down verified.' : 'Down accepted but unverified.') +
          ' Recovery is unverified. The selector may still be down. ' +
          e.message,
      );
    }
  }

  await send(action);
  try {
    const after = await readTarget();
    if (p && after.status === action)
      return result(true, 'Verified current selector state · ' + action);
    if (
      action === 'reset' &&
      after.incoming_bytes != null &&
      after.outgoing_bytes != null &&
      Number(after.incoming_bytes) === 0 &&
      Number(after.outgoing_bytes) === 0
    )
      return result(true, 'Verified that both traffic counters now read zero.');
    if (action === 'clear' && count(after.connection_count) === 'Down')
      return result(true, 'Phase 1 cleared. Reconnection depends on FortiOS and the peer.');
  } catch {
    // No write is retried when the readback fails.
  }
  return result(
    false,
    'API accepted the operation. The new state is unverified. Check the native monitor before acting again.',
  );
}
function confirmOperation(ctx, r, p, key) {
  if (ctx.busy || ctx.signal.aborted || ctx.stale) return;
  const [label, , impact] = actions[key],
    target = ctx.scope + '/' + r.name,
    subject = target + (p ? ' · ' + p.p2name + ' #' + p.p2serial : '');
  const cancel = button('Cancel', () => dialog.close());
  const go = button(
    'Confirm ' + label.toLowerCase(),
    async (e) => {
      if (!e.isTrusted || !dialog.open || ctx.busy || ctx.signal.aborted || ctx.stale) return;
      ctx.busy = true;
      ctx.stale = true;
      dialog.close();
      ctx.beforeAction?.();
      ctx.setBusy(true);
      ctx.reportAction('Checking the current target…', 'info');
      let sample;
      try {
        const result = await perform(ctx, r, p, key);
        sample = result.sample;
        ctx.stale = !result.confirmed;
        ctx.reportAction(
          label + ' · ' + subject + ' · ' + result.message,
          result.confirmed ? 'ok' : 'warn',
        );
      } catch (e) {
        ctx.reportAction(
          label + ' · ' + subject + ' · ' + e.message + ' Check current state before retrying.',
          'error',
        );
      } finally {
        if (!ctx.signal.aborted) await ctx.refreshInventory(sample);
        ctx.busy = false;
        if (!ctx.signal.aborted) ctx.setBusy(false);
      }
    },
    'danger',
  );
  const dialog = el(
    'dialog',
    'confirmation',
    el('h2', '', label + ' · ' + r.name),
    note(impact),
    el('p', '', 'Device · ', el('strong', '', location.host)),
    el('p', '', 'VDOM / tunnel · ', el('strong', '', target)),
    identityFacts(tunnelIdentity(r)),
    p ? el('p', '', 'Phase 2 · ' + p.p2name + ' / serial ' + p.p2serial) : null,
    el('div', 'row end', cancel, go),
  );
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  ctx.host.append(dialog);
  dialog.showModal();
  cancel.focus();
}
function op(ctx, inventory, r, p, key) {
  const b = button(
    actions[key][0],
    (e) => {
      if (e.isTrusted) confirmOperation(ctx, r, p, key);
    },
    'operate',
  );
  try {
    if (
      !ctx.scope ||
      !supported(ctx.info?.version) ||
      location.protocol !== 'https:' ||
      ctx.stale ||
      (inventory.version && inventory.version !== ctx.info.version)
    )
      throw Error('Requires HTTPS, a supported build and a verified REST VDOM. Refresh if stale.');
    match(inventory, r, p);
    if (key === 'clear' && count(r.connection_count) !== 'Up')
      throw Error('Reset requires an active Phase 1 connection.');
    if (key === 'phase2' && p.status !== 'up')
      throw Error('Reset requires an active selector. Use Bring up for a down selector.');
  } catch (e) {
    b.disabled = true;
    b.title = e.message;
  }
  return b;
}
function subnets(v) {
  if (!Array.isArray(v)) return display(v);
  return (
    v
      .map((x) =>
        object(x)
          ? [x.subnet ?? x.ip ?? display(x), x.port ? 'port ' + x.port : '', x.protocol_name]
              .filter(Boolean)
              .join(' ')
          : display(x),
      )
      .join(', ') || '—'
  );
}
function tunnelDetails(ctx, snap, r) {
  const reads = new AbortController();
  const id = tunnelIdentity(r, parentNames(snap.rows));
  const cli = [vpnCommand(0, id.profile)];
  if (!id.aggregate) cli.push(vpnCommand(2, id.name), vpnCommand(3, id.name));
  const blocks = list(r.proxyid).map((p) => {
    const controls = el('div', 'row');
    controls.append(op(ctx, snap, r, p, 'phase2'));
    if (p.status === 'up' || p.status === 'down')
      controls.append(op(ctx, snap, r, p, p.status === 'up' ? 'down' : 'up'));
    if (vpnCommand(1, p.p2name)) cli.push(vpnCommand(1, p.p2name));
    return el(
      'div',
      'selector',
      el('strong', '', 'Phase 2 · ' + display(p.p2name) + ' · ' + display(p.p2serial)),
      badge(p.status),
      el('p', '', 'Local · ' + subnets(p.proxy_src)),
      el('p', '', 'Remote · ' + subnets(p.proxy_dst)),
      controls,
    );
  });
  const links = el('div', 'row');
  if (id.name && !id.aggregate)
    links.append(logLink(id.name, ctx.scope, id.dialup ? 'Session logs' : 'VPN logs'));
  if (id.profile && id.dialup) links.append(logLink(id.profile, ctx.scope, 'Profile logs'));
  const diagnostics = details(
    'CLI diagnostics',
    snap.scopeVerified && ctx.scope
      ? commandList(ctx, cli, reads.signal)
      : note('The inventory did not confirm the VDOM. Tunnel commands were skipped.'),
  );
  diagnostics.open = true;
  const panel = el(
    'div',
    'drill',
    identityFacts(id),
    id.lock ? note(id.lock) : null,
    assess(r, id).map(([text, tone]) => note(text, tone)),
    links,
    el(
      'div',
      'selector',
      el('strong', '', 'Phase 1 · ' + display(id.name)),
      badge(id.aggregate ? 'Profile only' : count(r.connection_count)),
      el('div', 'row', op(ctx, snap, r, null, 'clear'), op(ctx, snap, r, null, 'reset')),
    ),
    blocks.length ? blocks : note('Selector data unavailable.'),
    diagnostics,
  );
  const close = () => {
    reads.abort();
    dialog.close();
  };
  const dialog = el(
    'dialog',
    'wide',
    el('div', 'row spread', el('h2', '', display(id.profile || id.name)), button('Close', close)),
    panel,
  );
  ctx.host.append(dialog);
  dialog.addEventListener('cancel', () => reads.abort(), { once: true });
  dialog.addEventListener(
    'close',
    () => {
      reads.abort();
      if (ctx.beforeAction === close) ctx.beforeAction = null;
      dialog.remove();
    },
    { once: true },
  );
  dialog.showModal();
  ctx.beforeAction = close;
}
export function vpn(ctx, panel) {
  const slot = el('div');
  panel.append(
    card('IPsec inventory', slot),
    card('Crypto diagnostics', commandList(ctx, commands.vpn)),
  );
  ctx.refreshInventory = (sample) =>
    fill(slot, async () => {
      const snap = sample ?? (await ctx.api.list(VPN));
      const parts = warnings(snap, ctx.scope);
      if (ctx.stale)
        parts.push(
          note(
            'Operations are locked until the last outcome is reconciled. Check the native monitor before refreshing.',
          ),
        );
      if (snap.rows.some((r) => !Array.isArray(r.proxyid) || r.connection_count == null))
        parts.push(note('Some tunnels have incomplete phase information. These rows remain visible.'));
      if (!snap.scopeVerified || !supported(ctx.info?.version) || location.protocol !== 'https:')
        parts.push(
          note('Operations are locked. A supported build, HTTPS and a confirmed VDOM are required.'),
        );
      const parents = parentNames(snap.rows);
      const records = new Map(snap.rows.map((r) => [r, tunnelIdentity(r, parents)]));
      if ([...records.values()].some((id) => id.dialup))
        parts.push(
          note(
            'Dial-up sessions share a Phase 1 profile. Match the session and member before a reset. Several peers can share a NAT address.',
            'info',
          ),
        );
      const selectorNames = (r) =>
        list(r.proxyid)
          .map((p) => p.p2name)
          .filter(validName)
          .join(', ');
      parts.push(
        grid(snap.rows, {
          columns: [
            'name',
            'username',
            'connection_count',
            'proxyid',
            'incoming_bytes',
            'outgoing_bytes',
          ],
          custom: true,
          labels: {
            name: 'Profile / session',
            parent: 'Parent',
            rgwy: 'Remote gateway',
            rport: 'Remote port',
            dialup_index: 'Dial-up index',
            username: 'Member / gateway',
            connection_count: 'Phase 1',
            proxyid: 'Phase 2',
            incoming_bytes: 'Incoming',
            outgoing_bytes: 'Outgoing',
            creation_time: 'Age (s)',
          },
          cellText: (r, k) => {
            const id = records.get(r);
            if (k === 'name')
              return [id.profile, id.name, id.index, id.dialup ? sessionLabel(id) : ''].join(' ');
            if (id.aggregate && k === 'connection_count') return 'Profile only';
            if (id.aggregate && k === 'proxyid') return '';
            if (k === 'username') return [id.member, id.endpoint].join(' ');
            if (k === 'proxyid') return phase2(r.proxyid) + ' ' + selectorNames(r);
            if (k === 'connection_count') return count(r.connection_count);
            return display(r[k]);
          },
          // Comma-separated parts keep each state readable after its name becomes an alias.
          reportText: (r, k) => {
            const id = records.get(r);
            const join = (parts) => [...new Set(parts.filter(Boolean))].join(', ') || '—';
            if (id.aggregate && ['connection_count', 'proxyid'].includes(k)) return 'Profile only';
            if (k === 'name') return join([id.profile, id.name]);
            if (k === 'username') return join([id.member, id.endpoint]);
            if (k === 'proxyid') return join([phase2(r.proxyid), selectorNames(r)]);
            if (k === 'connection_count') return count(r.connection_count);
            return display(r[k]);
          },
          render: {
            name: (_, r) => {
              const id = records.get(r);
              return stacked(
                el('strong', '', id.profile || 'Profile unconfirmed'),
                id.dialup ? sessionLabel(id) : '',
              );
            },
            username: (_, r) => {
              const id = records.get(r);
              if (id.aggregate) return id.sessions + (id.sessions === 1 ? ' session' : ' sessions');
              return stacked(id.member || (id.dialup ? 'Member unavailable' : '—'), id.endpoint);
            },
            connection_count: (x, r) => {
              if (records.get(r).aggregate) return badge('Profile only');
              const b = badge(count(x));
              b.title = 'Connections · ' + display(x);
              return b;
            },
            proxyid: (x, r) =>
              records.get(r).aggregate ? '—' : stacked(badge(phase2(x)), selectorNames(r)),
            incoming_bytes: bytes,
            outgoing_bytes: bytes,
          },
          extra: [['Inspect', (r) => button('Details', () => tunnelDetails(ctx, snap, r), 'inspect')]],
        }),
      );
      return parts;
    });
  return ctx.refreshInventory();
}
