import { catalog, inputKind, inputLabel, sessionCommands, toolCommand, validInput } from './catalog.js';
import { button, commandList, el, field } from './view.js';

const groups = Object.keys(catalog);
export function tools(ctx, panel) {
  const search = field('Find a tool or command'),
    tabs = el('div', 'tabs'),
    list = el('div', 'parts'),
    names = el('datalist');
  search.type = 'search';
  names.id = 'fgm-names';
  let group = groups[0];
  let running;

  function input(kind) {
    const f = field(inputLabel(kind));
    if (kind === 'name') f.setAttribute('list', names.id);
    return f;
  }
  function check(f, ok, message) {
    f.setCustomValidity(ok ? '' : message);
    if (!ok) f.reportValidity();
    return ok;
  }
  function tool([title, command, about]) {
    const kind = inputKind(command),
      out = el('div'),
      fields = command
        ? kind
          ? [input(kind)]
          : []
        : ['Source IPv4', 'Destination IPv4', 'Port'].map((x) => field(x));
    const run = () => {
      const values = fields.map((f) => f.value.trim());
      fields.forEach((f) => f.setCustomValidity(''));
      let commands;
      if (command) {
        if (
          kind &&
          !check(fields[0], validInput(kind, values[0]), 'Enter one ' + inputLabel(kind) + '.')
        )
          return;
        commands = [toolCommand(command, values[0], ctx.info?.version)];
      } else {
        const [src, dst, port] = values;
        commands = sessionCommands({ src, dst, port });
        if (!check(fields[0], commands.length, 'Enter a valid source or destination address.')) return;
      }
      // One answer at a time: a second click stops the previous command.
      running?.abort();
      running = new AbortController();
      out.replaceChildren(commandList(ctx, commands, running.signal, !command));
    };
    for (const f of fields) {
      f.oninput = () => fields.forEach((x) => x.setCustomValidity(''));
      f.onkeydown = (e) => {
        if (e.key === 'Enter') run();
      };
    }
    return el(
      'section',
      'tool',
      el(
        'div',
        'toolhead',
        el('div', '', el('h3', '', title), about && el('p', 'muted', about)),
        el('div', 'gridtools', fields, button('Run', run)),
      ),
      el(
        'code',
        '',
        command
          ? toolCommand(command, '…', ctx.info?.version) || command.replace(/^!/, '')
          : 'diagnose sys session list',
      ),
      out,
    );
  }
  function draw() {
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    const found = words.length
      ? Object.entries(catalog).flatMap(([name, items]) =>
          items.filter((item) => {
            const text = [name, ...item].join(' ').toLowerCase();
            return words.every((w) => text.includes(w));
          }),
        )
      : catalog[group];
    [...tabs.children].forEach((b, i) =>
      b.setAttribute('aria-pressed', !words.length && groups[i] === group),
    );
    running?.abort();
    list.replaceChildren(...found.map(tool));
    if (!found.length) list.append(el('p', 'empty', 'No matching tool.'));
  }
  tabs.append(
    ...groups.map((name) =>
      button(name, () => {
        group = name;
        search.value = '';
        draw();
      }),
    ),
  );
  search.oninput = draw;
  panel.append(search, tabs, names, list);
  draw();
  // Interface-mode tunnels are interfaces too. Without this list the field still accepts typing.
  return ctx.api
    ?.request('cmdb/system/interface', { format: 'name' })
    .then((d) => names.append(...d.results.map((x) => Object.assign(el('option'), { value: x.name }))))
    .catch(() => {});
}
