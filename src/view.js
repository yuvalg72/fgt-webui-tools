import { parseOutput, scopeConflict, secretWord } from './cli.js';

export function display(x) {
  if (x == null || x === '') return '—';
  if (Array.isArray(x)) return x.map(display).join(', ') || '—';
  if (typeof x === 'object') return typeof x.name === 'string' ? x.name : JSON.stringify(x);
  return String(x);
}
export function el(tag, cls, ...children) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    n.append(child instanceof Node ? child : display(child));
  }
  return n;
}
export function button(label, action, cls = '') {
  const b = el('button', cls, label);
  b.type = 'button';
  b.addEventListener('click', action);
  return b;
}
export function field(text, value = '') {
  const f = el('input');
  f.placeholder = text;
  f.value = value;
  f.autocomplete = 'off';
  f.setAttribute('aria-label', text);
  return f;
}
export function note(msg, type = 'warn') {
  return el('div', 'notice ' + type, msg);
}
export function details(title, ...parts) {
  return el('details', '', el('summary', '', title), ...parts);
}
export function badge(value) {
  const s = display(value);
  const tone =
    /^(up|accept|enabled?|true|reachable|success|synchronized|alive|established|full)$/i.test(s)
      ? 'good'
      : /^(down|deny|drop|failed|false|unreachable|error|dead|idle)$/i.test(s)
        ? 'bad'
        : 'dim';
  return el('span', 'badge ' + tone, s);
}
export const facts = (items) =>
  el(
    'div',
    'facts',
    items.map(([a, b]) => el('div', '', el('small', '', a), el('strong', '', display(b)))),
  );
export function card(title, ...parts) {
  return el('section', '', el('h3', '', title), ...parts);
}
export function warnings(result, scope) {
  const notes = result.notes.map((t) => note('Partial results · ' + t));
  if (scope && !result.scopeVerified)
    notes.push(
      note('The response did not confirm the requested VDOM. Verify scope in the native GUI.'),
    );
  return notes;
}
export async function fill(panel, loader) {
  panel.replaceChildren(el('p', 'muted', 'Loading…'));
  try {
    const r = await loader();
    panel.replaceChildren(...(Array.isArray(r) ? r : [r]));
  } catch (e) {
    panel.replaceChildren(note(e.message, 'error'));
  }
}
export function grid(
  rows,
  {
    columns,
    render = {},
    custom = false,
    labels = {},
    extra = [],
    limit = 40,
    search = true,
    cellText = (r, k) => display(r[k]),
    reportText = cellText,
  } = {},
) {
  if (!rows.length) return el('p', 'empty', 'No records returned.');
  const keys = new Set();
  rows.forEach((row) => Object.keys(row).forEach((k) => keys.add(k)));
  const defaults = columns || [...keys];
  const all = [...new Set([...defaults, ...keys])];
  // Optional columns show whatever the API returned. Never print a field named like a secret.
  const secret = (k) => secretWord.test(k);
  const plainText = (row, k, read) => (secret(k) ? '[hidden]' : read(row, k));
  const box = el('div', 'grid'),
    tools = el('div', 'gridtools'),
    body = el('div', 'scroll'),
    foot = el('div', 'foot');
  const input = field('Filter rows');
  input.type = 'search';
  let active = [...defaults],
    offset = 0,
    sort = '',
    asc = true;
  const name = (k) => (Object.hasOwn(labels, k) ? labels[k] : k);
  const collate = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  const visible = () => {
    const q = input.value.trim().toLowerCase();
    const filtered = q
      ? rows.filter((row) => active.some((k) => plainText(row, k, cellText).toLowerCase().includes(q)))
      : rows.slice();
    if (sort)
      filtered.sort(
        (a, b) =>
          collate.compare(plainText(a, sort, cellText), plainText(b, sort, cellText)) * (asc ? 1 : -1),
      );
    return filtered;
  };
  // Every row that passes the current filter, not just the page on screen.
  box.table = () => ({
    columns: active.map(name),
    rows: visible().map((row) => active.map((k) => plainText(row, k, reportText))),
  });
  const draw = () => {
    const filtered = visible();
    const tr = el('tr');
    for (const k of active) {
      const b = button(
        name(k) + (sort === k ? (asc ? ' ↑' : ' ↓') : ''),
        () => {
          asc = sort !== k || !asc;
          sort = k;
          offset = 0;
          draw();
        },
        'header',
      );
      tr.append(el('th', '', b));
    }
    extra.forEach(([n]) => tr.append(el('th', '', n)));
    const tbody = el('tbody');
    for (const row of filtered.slice(offset, offset + limit)) {
      const line = el('tr');
      for (const k of active) {
        const value = secret(k) ? '[hidden]' : Object.hasOwn(row, k) ? row[k] : undefined;
        const out = Object.hasOwn(render, k) ? render[k](value, row) : display(value);
        line.append(el('td', '', out ?? '—'));
      }
      for (const [, fn] of extra) line.append(el('td', '', fn(row)));
      tbody.append(line);
    }
    body.replaceChildren(el('table', '', el('thead', '', tr), tbody));
    const n = filtered.length;
    foot.replaceChildren(
      el(
        'span',
        'muted',
        n ? offset + 1 + '–' + Math.min(offset + limit, n) + ' of ' + n : 'No matches',
      ),
    );
    if (n > limit) {
      const prev = button('Previous', () => {
        offset = Math.max(0, offset - limit);
        draw();
      });
      const next = button('Next', () => {
        offset += limit;
        draw();
      });
      prev.disabled = offset === 0;
      next.disabled = offset + limit >= n;
      foot.append(prev, next);
    }
  };
  if (search) {
    input.oninput = () => {
      offset = 0;
      draw();
    };
    tools.append(input);
  }
  if (custom) {
    const picker = el('div', 'picker');
    const set = (arr) => {
      active = arr.slice();
      offset = 0;
      sort = '';
      options();
      draw();
    };
    function options() {
      picker.replaceChildren(
        el(
          'div',
          'row',
          button('Default', () => set(defaults)),
          button('All columns', () => set(all)),
        ),
      );
      const opts = el('div', 'checks');
      for (const k of all) {
        const chk = el('input');
        chk.type = 'checkbox';
        chk.checked = active.includes(k);
        chk.onchange = () => {
          if (!chk.checked && active.length === 1) {
            chk.checked = true;
            return;
          }
          active = all.filter((v) => (v === k ? chk.checked : active.includes(v)));
          if (!active.includes(sort)) sort = '';
          offset = 0;
          draw();
        };
        opts.append(el('label', '', chk, name(k)));
      }
      picker.append(opts);
    }
    options();
    picker.hidden = true;
    tools.append(
      button('Columns', () => {
        picker.hidden = !picker.hidden;
      }),
    );
    box.append(tools, picker);
  } else if (search) box.append(tools);
  box.append(body, foot);
  draw();
  return box;
}

function showResult(ctx, cmd, body, r) {
  const raw = el('pre', '', r.body);
  const denied =
    /^(?:command fail\b|command parse error\b|unknown (?:command|action)\b|permission denied\b|access denied\b)/im.test(
      r.body,
    );
  body.append(el('p', 'muted', 'CLI prompt · ' + r.host + (r.domain ? ' · ' + r.domain : '')));
  if (scopeConflict(ctx.scope, r.domain, ctx.cli.vdom.mode))
    body.append(note('The CLI prompt does not confirm the selected REST VDOM.'));
  const parsed = denied ? [] : parseOutput(cmd, r.body);
  if (parsed.length)
    body.append(grid(parsed), details('Original output · sensitive lines filtered', raw));
  else body.append(raw);
  return !denied;
}

// With fold, only the last command is the answer. The steps before it stay available below it.
export function commandList(ctx, list, signal, fold = false) {
  const out = el('div', 'commands');
  const commands = [...new Set(list.filter(Boolean))];
  if (!commands.length) {
    out.append(note('No eligible command. Check the configured object names.'));
    return out;
  }
  const progress = el('p', 'hint');
  progress.setAttribute('role', 'status');
  out.append(progress);
  const steps = fold && details('Steps');
  const items = commands.map((cmd, i) => {
    const status = el('span', 'badge dim', 'Queued');
    const body = el('div', 'result');
    (steps && i < commands.length - 1 ? steps : out).append(
      el('div', 'cmd', el('code', '', cmd), status),
      body,
    );
    return { cmd, status, body };
  });
  if (steps) out.append(steps);
  const canceled = () => ctx.signal.aborted || signal?.aborted;
  async function collect() {
    let completed = 0;
    for (const [i, { cmd, status, body }] of items.entries()) {
      if (canceled()) return;
      progress.textContent = 'Reading · ' + (i + 1) + ' of ' + items.length;
      status.textContent = 'Reading…';
      try {
        const r = await ctx.cli.run(cmd, signal);
        if (canceled()) return;
        const ok = showResult(ctx, cmd, body, r);
        status.textContent = ok ? 'Received' : 'Rejected';
        status.className = ok ? 'badge good' : 'badge bad';
        if (ok) completed++;
        else if (steps) throw Error('A step was rejected. The search stopped.');
      } catch (e) {
        if (canceled()) {
          status.textContent = progress.textContent = 'Stopped';
          return;
        }
        if (status.textContent !== 'Rejected') status.textContent = 'Unavailable';
        status.className = 'badge bad';
        body.append(note(e.message, 'error'));
        if (steps) steps.open = true;
        // A lost transport or unverified prompt ends this batch. Never replay a command.
        for (const item of items.slice(i + 1)) item.status.textContent = 'Skipped';
        break;
      }
    }
    progress.textContent = completed + ' of ' + items.length + ' received';
  }
  collect();
  return out;
}
