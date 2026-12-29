import { el, button, note } from './view.js';

// Values that carry meaning without identifying a customer, device or person.
const plain =
  /^(?:—|-?\d+(?:,\d{3})*(?:\.\d+)? ?(?:%|ms|[KMGT]?B)?|(?:en|dis)abled?|up|down|unknown|alive|dead|error|accept|deny|drop|ipsec|true|false|yes|no|all|any|none|always|root|(?:un)?reachable|received|rejected|static|connected?|local|bgp|ospf6?|rip|isis|kernel|established|idle|active|full|profile only|no selectors|\d+ up · \d+ down(?: · \d+ unknown)?|(?:all|dns|https?|ping|ssh|ntp|snmp)(?:_\w+)?)$/i;
// These columns still pass the address and serial filters. Every other column is replaced.
const structural = new Set(
  'action status state nat log group version proto protocol type fortios build interval sync metric distance priority age uptime device-time-utc server-mode reachable'.split(
    ' ',
  ),
);
const mask = /^(?:0\.0\.0\.0|(?:255\.){1,3}\d+(?:\.0)*)$/;
const private4 = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|127\.)/;
const isIPv6 = (s) => {
  if (s === '::' || (s.match(/:/g) || []).length < 2) return false;
  try {
    return !!new URL('http://[' + s + ']/');
  } catch {
    return false;
  }
};

// One alias per value for the whole report, so rows can still be compared with each other.
export function sanitizer(identifiers = []) {
  const aliases = new Map(),
    counts = {};
  let names;
  const alias = (kind, value) => {
    const key = value.toLowerCase();
    if (!aliases.has(key)) {
      counts[kind] = (counts[kind] || 0) + 1;
      aliases.set(key, kind + '-' + counts[kind]);
      names = null;
    }
    return aliases.get(key);
  };
  for (const [kind, value] of identifiers) if (value) alias(kind, String(value));
  function text(value) {
    let s = String(value);
    names ??= [...aliases.keys()]
      .filter((k) => k.length > 1)
      .sort((a, b) => b.length - a.length)
      .map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
      .join('|');
    if (names)
      s = s.replace(new RegExp('(?<![\\w.-])(?:' + names + ')(?![\\w-])', 'gi'), (x) =>
        aliases.get(x.toLowerCase()),
      );
    return s
      .replace(/[\w.+-]+@[\w.-]+/g, (x) => alias('account', x))
      .replace(/\b(?:[\da-f]{2}[:-]){5}[\da-f]{2}\b/gi, (x) => alias('mac', x))
      .replace(/\bF[A-Z0-9]{15}\b/g, (x) => alias('serial', x))
      .replace(/(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g, (x) =>
        mask.test(x) ? x : alias(private4.test(x) ? 'private-ip' : 'public-ip', x),
      )
      .replace(/(?<![\w:.])[\da-f:.]*:[\da-f:.]*(?![\w:])/gi, (x) => (isIPv6(x) ? alias('ipv6', x) : x))
      .replace(/\b(?:[a-z\d](?:[a-z\d-]*[a-z\d])?\.)+[a-z]{2,}\b/gi, (x) => alias('host', x));
  }
  function cell(column, value) {
    const s = String(value).trim();
    const kind = column.toLowerCase().replace(/[^a-z\d]+/g, '-');
    // An AS number is short but can name its owner.
    if (kind === 'remote-as' && s !== '—') return alias(kind, s);
    if (plain.test(s)) return s;
    if (structural.has(kind)) return text(s);
    return s
      .split(', ')
      .map((part) => {
        if (plain.test(part)) return part;
        const seen = text(part);
        // An address or known name is already hidden. Anything else is a free-form identifier.
        return seen !== part && /^[a-z\d-]+-\d+(?:[/:]\d+)?$/.test(seen) ? seen : alias(kind, part);
      })
      .join(', ');
  }
  return { text, cell };
}

const line = (cells) =>
  '| ' + cells.map((c) => c.replace(/\|/g, '\\|').replace(/\n/g, ' ')).join(' | ') + ' |';
export function compose({ title, version, firmware, identifiers = [], checks, sections }, includeCLI) {
  const safe = sanitizer(identifiers);
  const out = [
    '# FG-Magic report · ' + title,
    '',
    '- FG-Magic ' + version,
    '- FortiOS ' + (firmware || 'unavailable'),
    '- Created ' + new Date().toISOString(),
    '- Names and addresses are replaced with aliases. Review before sharing.',
  ];
  // Tables come first so that their names are also hidden in free text.
  const tables = sections.map(({ tables }) =>
    tables.flatMap(({ columns, rows }) => [
      '',
      line(columns),
      line(columns.map(() => '---')),
      ...rows.map((row) => line(row.map((v, i) => safe.cell(columns[i], v)))),
    ]),
  );
  sections.forEach(({ title, notes, commands }, i) => {
    out.push('', '## ' + title, ...notes.map((n) => '\n> ' + safe.text(n)), ...tables[i]);
    for (const { name, status, output } of commands) {
      out.push('', '`' + safe.text(name) + '` · ' + status);
      if (output && includeCLI)
        out.push('', '```text', safe.text(output).replace(/`{3,}/g, "'''"), '```');
    }
  });
  out.push('', '## Connection checks', '', ...checks.map(([k, v]) => '- ' + k + ' · ' + safe.text(v)));
  return out.join('\n') + '\n';
}

export function collect(main) {
  const text = (n) => n.textContent.trim();
  // A tool that has not run has nothing to report.
  const blocks = [...main.querySelectorAll('.parts > .facts, .parts > .notice, section')].filter(
    (block) => !block.matches('.tool') || block.querySelector('.cmd'),
  );
  return blocks.map((block) => {
    const own = (selector) =>
      [block, ...block.querySelectorAll(selector)].filter(
        (n) => n.matches(selector) && !n.closest('.result'),
      );
    const items = own('.facts').map((f) => ({
      columns: ['Property', 'Value'],
      facts: [...f.children].map((c) => [text(c.children[0]), text(c.children[1])]),
    }));
    return {
      title: block.querySelector('h3')?.textContent || 'Summary',
      notes: own('.notice').map(text),
      tables: [
        ...items.map(({ facts }) => ({
          columns: facts.map((f) => f[0]),
          rows: [facts.map((f) => f[1])],
        })),
        ...own('.grid')
          .filter((g) => g.table)
          .map((g) => g.table()),
      ],
      commands: own('.cmd').map((c) => ({
        name: text(c.querySelector('code')),
        status: text(c.querySelector('.badge')),
        output: c.nextElementSibling?.querySelector('pre')?.textContent || '',
      })),
    };
  });
}

export function openReport(root, main, meta) {
  const sections = collect(main);
  const cli = el('input');
  cli.type = 'checkbox';
  const preview = el('textarea');
  preview.readOnly = true;
  preview.setAttribute('aria-label', 'Report preview');
  const draw = () => {
    preview.value = compose({ ...meta, sections }, cli.checked);
  };
  cli.onchange = draw;
  const save = button('Save file', () => {
    const link = el('a');
    link.href = URL.createObjectURL(new Blob([preview.value], { type: 'text/markdown' }));
    link.download = 'fg-magic-report.md';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });
  const dialog = el(
    'dialog',
    'wide report',
    el(
      'div',
      'row spread',
      el('h2', '', 'Report · ' + meta.title),
      button('Close', () => dialog.close()),
    ),
    note(
      'Known names, addresses, serials and accounts are replaced. Free text can still identify a device. Read the preview before sharing.',
    ),
    preview,
    el('div', 'row spread', el('label', '', cli, ' Include CLI output'), save),
  );
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  draw();
  root.append(dialog);
  dialog.showModal();
}
