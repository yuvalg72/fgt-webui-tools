import { client, STATUS, object, scopeOK, supported } from './api.js';
import { guiCandidate, fortiGateStatus } from './launch.js';
import { ConsoleQueue, vdomMode } from './cli.js';
import { el, button, field, note, details } from './view.js';
import { system, arp, local, ntp, firewall } from './modules.js';
import { vpn } from './vpn.js';

// Keep the original singleton key so an older open panel cannot start a second CLI session.
const id = 'fg-magic-tools-v030';
async function boot() {
  if (!guiCandidate()) return;
  const old = document.getElementById(id);
  if (old) {
    if (old.shadowRoot?.querySelector('.frame')) old.dispatchEvent(new Event('fgm-open'));
    return;
  }
  // Coalesce clicks while the initial check is in flight without adding a DOM placeholder.
  const pending = Symbol.for(id);
  if (document[pending]) return;
  const requested = new URL(location.href).searchParams.get('vdom');
  const scope = scopeOK(requested) ? requested : '';
  const controller = new AbortController();
  const cancel = () => controller.abort();
  document[pending] = true;
  window.addEventListener('pagehide', cancel, { once: true });
  let status;
  try {
    status = await client({ scope, signal: controller.signal, timeout: 6000 }).request(STATUS);
  } catch {
    return;
  } finally {
    window.removeEventListener('pagehide', cancel);
    delete document[pending];
  }
  if (
    controller.signal.aborted ||
    !fortiGateStatus(status) ||
    !guiCandidate() ||
    new URL(location.href).searchParams.get('vdom') !== requested ||
    document.getElementById(id)
  )
    return;
  mount(scope, status);
}

function mount(currentScope, initialStatus) {
  const host = document.createElement('div');
  host.id = id;
  const root = host.attachShadow({ mode: 'open' });
  if ('adoptedStyleSheets' in root && 'replaceSync' in CSSStyleSheet.prototype) {
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(FGM_THEME);
    root.adoptedStyleSheets = [sheet];
  } else root.append(el('style', '', FGM_THEME));

  const pages = [
    [
      'System info',
      system,
      'Device status and system settings',
      'M3 4h18v13H3zM8 21h8m-4-4v4M6 9h5M6 12h8',
    ],
    [
      'ARP info',
      arp,
      'Address resolution and neighbor states',
      'M9 3h6v6H9zM3 16h6v5H3zM15 16h6v5h-6zM12 9v4m-6 3v-3h12v3',
    ],
    [
      'Local-in policy',
      local,
      'Rules for traffic addressed to this FortiGate',
      'M12 2l9 4v5q-1 8-9 11Q4 19 3 11V6zM8 12l3 3 5-6',
    ],
    [
      'NTP info',
      ntp,
      'Clock, server reachability and synchronization',
      'M12 3a9 9 0 1 0 .1 0M12 7v5l4 2',
    ],
    [
      'Firewall policy',
      firewall,
      'Policy inventory and object references',
      'M3 4h18v16H3zM3 9h18M3 15h18M10 9V4m4 11V9m-4 11v-5',
    ],
    [
      'IPsec tunnels',
      vpn,
      'Gateways, selectors and traffic counters',
      'M9 14l6-6M6 10l-2 2a5 5 0 0 0 7 7l3-3M18 14l2-2a5 5 0 0 0-7-7l-3 3',
    ],
  ];
  function icon(path) {
    const ns = 'http://www.w3.org/2000/svg',
      svg = document.createElementNS(ns, 'svg'),
      s = document.createElementNS(ns, 'path');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    s.setAttribute('d', path);
    svg.append(s);
    return svg;
  }
  let index = 0,
    ctx,
    disposed = false,
    records = new Map();
  let vdomState = {};
  const vdom = field('VDOM', currentScope),
    device = el('span', 'device', 'Checking device…'),
    vlabel = el('strong', 'version', 'FG-Magic');
  vdom.maxLength = 79;
  const diagBody = el('div', 'diagbody');
  const diag = details('Connection checks', diagBody);
  diag.className = 'diagnostics';
  const updateChecks = () => {
    diagBody.replaceChildren(
      ...[...records].map(([k, v]) => el('div', 'pair', el('code', '', k), el('span', '', v))),
    );
  };
  const heading = el('h2'),
    desc = el('p', 'muted'),
    banner = el('div', 'banner'),
    main = el('div', 'content');
  main.tabIndex = -1;
  const nav = el('nav');
  const buttons = pages.map(([name, , , path], i) => {
    const b = button(name, () => show(i), 'page');
    b.prepend(icon(path));
    nav.append(b);
    return b;
  });
  const close = button('×', () => destroy(), 'square');
  close.title = 'Close Tools';
  close.setAttribute('aria-label', 'Close Tools');
  const minimize = button('−', () => hide(), 'square');
  minimize.title = 'Minimize';
  minimize.setAttribute('aria-label', 'Minimize');
  const reopen = button('Tools', () => open(), 'reopen');
  reopen.hidden = true;
  const refresh = button('Refresh', () => show(index), 'refresh');
  refresh.prepend(icon('M20 4v6h-6M4 20v-6h6M5 9a8 8 0 0 1 14-1l1 2M4 14l1 2a8 8 0 0 0 14-1'));
  const apply = button('Apply', setScope);
  const bar = el(
    'div',
    'top',
    el('div', 'identity', vlabel, device),
    el('span', 'lock', 'Automatic diagnostics'),
    minimize,
    close,
  );
  const actions = el('div', 'scope', el('label', '', 'REST VDOM ', vdom), apply);
  const pending = note('VDOM edit pending. Apply it or restore the previous name to use this view.');
  pending.hidden = true;
  const syncField = () => {
    main.inert = currentScope !== vdom.value;
    pending.hidden = !main.inert;
    apply.hidden = !main.inert;
  };
  function credit(label, url, cls = '') {
    const link = el('a', cls, label);
    link.href = url;
    link.title = link.href;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.referrerPolicy = 'no-referrer';
    return link;
  }
  const fork = credit('yuvalg72', 'https://github.com/yuvalg72/fgt-webui-tools', 'fork');
  fork.prepend(el('span', '', 'Fork by'));
  fork.append(icon('M14 4h6v6M20 4l-9 9M10 5H5v14h14v-5'));
  const left = el(
    'aside',
    '',
    el('div', 'brand', icon('M12 2l9 4v6q-1 7-9 10Q4 19 3 12V6zM8 9h8M8 13h5'), el('b', '', 'Tools')),
    el('div', 'navtitle', 'DIAGNOSTICS'),
    nav,
    el(
      'footer',
      'credits',
      el('div', 'stamp', 'FG-Magic / ' + FGM_VERSION),
      fork,
      el(
        'div',
        'source',
        'Original ',
        credit('fwsec', 'https://github.com/fwsec/fgt-webui-tools'),
        ' · ',
        credit('GPLv3', 'https://github.com/fwsec/fgt-webui-tools/blob/main/LICENSE'),
      ),
    ),
  );
  const page = el(
    'div',
    'work',
    bar,
    el('div', 'context', actions, refresh),
    el('div', 'heading', heading, desc),
    pending,
    banner,
    main,
    diag,
  );
  const frame = el('div', 'frame', left, page);
  frame.setAttribute('role', 'region');
  frame.setAttribute('aria-label', 'FG-Magic Tools');
  const shield = el('div', 'shield');
  root.append(shield, frame, reopen);
  const previous = document.activeElement;
  function hide() {
    if (ctx?.busy) return;
    if (root.querySelector('dialog[open]')) return;
    shield.hidden = true;
    frame.hidden = true;
    reopen.hidden = false;
    reopen.focus();
  }
  function open() {
    shield.hidden = false;
    frame.hidden = false;
    reopen.hidden = true;
    buttons[index].focus();
  }
  function destroy(force = false) {
    if (disposed || (!force && ctx?.busy)) return;
    disposed = true;
    ctx?.controller.abort();
    window.removeEventListener('pagehide', unload);
    host.remove();
    if (!force && previous?.isConnected) previous.focus({ preventScroll: true });
  }
  const unload = () => destroy(true);
  window.addEventListener('pagehide', unload, { once: true });
  host.addEventListener('fgm-open', open);
  root.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !root.querySelector('dialog[open]')) hide();
    e.stopPropagation();
  });
  vdom.onkeydown = (e) => {
    if (e.key === 'Enter') setScope();
  };
  function setScope() {
    const v = vdom.value.trim();
    if (v && !scopeOK(v)) {
      vdom.setCustomValidity('Enter one VDOM name. Clear the field to use the session default.');
      vdom.reportValidity();
      return;
    }
    vdom.setCustomValidity('');
    currentScope = v;
    show(index);
  }
  vdom.oninput = () => {
    vdom.setCustomValidity('');
    syncField();
  };
  function setBusy(busy) {
    for (const n of [...buttons, close, minimize, vdom, apply, refresh]) n.disabled = busy;
  }
  function reportAction(msg, tone) {
    banner.replaceChildren(note(msg, tone));
  }
  async function show(i, verified) {
    if (ctx?.busy || disposed) return;
    ctx?.controller.abort();
    root.querySelectorAll('dialog').forEach((d) => d.remove());
    index = i;
    vdom.value = currentScope;
    syncField();
    const controller = new AbortController(),
      signal = controller.signal;
    records = new Map();
    const report = (key, value) => {
      if (!signal.aborted) {
        records.set(key, value);
        updateChecks();
      }
    };
    const scope = currentScope;
    const context = (ctx = { controller, signal, scope, host: root, reportAction, setBusy });
    heading.textContent = pages[i][0];
    desc.textContent = pages[i][2];
    banner.replaceChildren();
    buttons.forEach((b, j) => b.setAttribute('aria-current', j === i ? 'page' : 'false'));
    report('Transport', location.protocol === 'https:' ? 'HTTPS' : 'HTTP · operations and CLI locked');
    report('CLI', 'No commands for this view');
    const slot = el('div', 'pageview', el('p', 'muted', 'Reading device status…'));
    main.replaceChildren(slot);
    main.scrollTop = 0;
    device.textContent = 'Checking status…';
    vlabel.textContent = 'FG-Magic';
    const statusClient = client({ scope, signal, report, timeout: 6000 });
    try {
      const status = verified ?? (await statusClient.request(STATUS));
      if (verified) report(STATUS, 'FortiGate verified');
      if (signal.aborted) return;
      if (!object(status.results)) throw Error('Unexpected system status format.');
      context.info = status;
      if (!scope && scopeOK(status.vdom)) {
        currentScope = context.scope = status.vdom;
        if (!vdom.value) vdom.value = status.vdom;
        syncField();
      }
      vlabel.textContent = String(status.results.hostname || 'FortiGate');
      device.textContent =
        [status.version, status.build ? 'build ' + status.build : ''].filter(Boolean).join(' · ') ||
        'Version unavailable';
      report(
        'Compatibility',
        supported(status.version)
          ? 'Target release family · verify on device'
          : 'Unrecognized release · viewing only',
      );
      if (!status.results.hostname) report('Prompt', 'Host missing · detect from CLI');
      if (!supported(status.version))
        banner.replaceChildren(
          note('Unrecognized firmware. Operations are disabled. Verify results in the native GUI.'),
        );
    } catch (e) {
      if (signal.aborted) return;
      context.error = e.message;
      device.textContent = 'Status unavailable';
      if (i !== 0)
        banner.replaceChildren(note('System status unavailable. Viewing only. ' + e.message));
    }
    if (signal.aborted) return;
    context.api = client({ scope: context.scope, signal, report });
    report('REST VDOM', context.scope || 'Session default · not confirmed');
    // Reuse mode information from the automatic System checks only for this device.
    const result = context.info?.results;
    const identity = context.info?.serial || result?.hostname;
    if (!identity || identity !== vdomState.identity) vdomState = { identity };
    vdomState.mode =
      vdomMode(
        result?.vdom_mode,
        result?.['vdom-mode'],
        result?.vdom_enabled,
        result?.virtual_domain,
      ) ?? vdomState.mode;
    context.cli = new ConsoleQueue({
      vdom: vdomState,
      hostname: context.info?.results?.hostname || '',
      scope: context.scope,
      signal,
      state: (s) => report('CLI', s),
    });
    slot.replaceChildren();

    const body = el('div', 'parts');
    slot.prepend(body);
    try {
      await pages[i][1](context, body);
    } catch (e) {
      body.append(note(e.message, 'error'));
    }
  }
  document.body.append(host);
  open();
  show(0, initialStatus);
}
if (document.body) boot();
else document.addEventListener('DOMContentLoaded', boot, { once: true });
