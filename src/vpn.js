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
function match(snapshot, r, p) {
  if (!snapshot.scopeVerified || snapshot.notes.length)
    throw Error('A complete, VDOM-confirmed inventory is required.');
  const same = snapshot.rows.filter((x) => x.name === r.name);
  if (
    !validName(r.name) ||
    same.length !== 1 ||
    ['parent', 'tun_id', 'rgwy', 'dialup_index'].some((k) => same[0][k] !== r[k])
  )
    throw Error('Tunnel missing, changed or ambiguous. Refresh the inventory.');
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
    await send('down');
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
  const p1 = r.parent || r.name;
  const cli = [vpnCommand(0, p1), vpnCommand(2, p1), vpnCommand(3, p1)];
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
  if (validName(r.name)) links.append(logLink(r.name, ctx.scope, 'VPN logs'));
  if (validName(r.parent)) links.append(logLink(r.parent, ctx.scope, 'Parent logs'));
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
    links,
    el(
      'div',
      'selector',
      el('strong', '', 'Phase 1 · ' + display(r.name)),
      badge(count(r.connection_count)),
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
    el('div', 'row spread', el('h2', '', display(r.name)), button('Close', close)),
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
      parts.push(
        grid(snap.rows, {
          columns: [
            'name',
            'parent',
            'rgwy',
            'username',
            'connection_count',
            'proxyid',
            'incoming_bytes',
            'outgoing_bytes',
            'creation_time',
          ],
          custom: true,
          labels: {
            name: 'Tunnel',
            parent: 'Parent',
            rgwy: 'Remote gateway',
            username: 'Peer',
            connection_count: 'Phase 1',
            proxyid: 'Phase 2',
            incoming_bytes: 'Incoming',
            outgoing_bytes: 'Outgoing',
            creation_time: 'Age (s)',
          },
          render: {
            connection_count: (x) => {
              const b = badge(count(x));
              b.title = 'Connections · ' + display(x);
              return b;
            },
            proxyid: (x) => badge(phase2(x)),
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
