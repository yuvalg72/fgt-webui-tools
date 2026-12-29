/* FG-Magic 0.3.5 | Fork by yuvalg72 | Based on fwsec/FortiGate WebUI Tools by Danny Jung and contributors | GNU GPLv3 | see LICENSE */
(() => {
  // src/api.js
  var STATUS = "monitor/system/status";
  var VPN = "monitor/vpn/ipsec";
  var object = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  var supported = (v) => /^v?7\.(2|4|6)\.\d+\b/.test(v);
  var scopeOK = (v) => typeof v === "string" && /^[\p{L}\p{N}_. -]{1,79}$/u.test(v) && v === v.trim() && v.toLowerCase() !== "global";
  function readCookie(raw) {
    const matches = raw.split(";").map((p) => p.trim()).filter((p) => /^ccsrftoken[\w-]*=/.test(p));
    if (matches.length !== 1) throw Error("CSRF cookie unavailable or ambiguous. Operation stopped.");
    let t = matches[0].slice(matches[0].indexOf("=") + 1);
    try {
      t = decodeURIComponent(t);
      if (t.startsWith('"')) t = JSON.parse(t);
    } catch {
      throw Error("Invalid CSRF cookie. Operation stopped.");
    }
    if (typeof t !== "string" || !/^[\x21-\x7E]{1,1024}$/.test(t) || /[";,]/.test(t))
      throw Error("Invalid CSRF cookie.");
    return t;
  }
  function client({ scope = "", signal, timeout = 12e3, report = () => {
  } } = {}) {
    if (scope && !scopeOK(scope)) throw Error("Invalid VDOM. Enter one domain name.");
    async function request(path, params = {}, payload) {
      const writing = payload !== void 0;
      if (!/^(monitor|cmdb)\/[\w/-]+$/.test(path)) throw Error("Invalid endpoint");
      if (writing && (!scope || location.protocol !== "https:" || !/^monitor\/vpn\/(ipsec\/tunnel_(up|down|reset_stats)|ike\/clear)$/.test(path)))
        throw Error("Operation blocked by scope or transport checks.");
      const u = new URL("/api/v2/" + path, location.origin);
      for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
      if (scope) u.searchParams.set("vdom", scope);
      const controller = new AbortController();
      const abort = () => controller.abort();
      if (signal?.aborted) throw Error("View closed");
      signal?.addEventListener("abort", abort, { once: true });
      const timer = setTimeout(abort, timeout);
      let phase = "Connecting";
      try {
        const options = {
          mode: "same-origin",
          credentials: "same-origin",
          redirect: "error",
          cache: "no-store",
          signal: controller.signal,
          headers: { Accept: "application/json" }
        };
        if (writing) {
          options.method = "POST";
          options.headers["Content-Type"] = "application/json;charset=UTF-8";
          options.headers["X-Csrftoken"] = readCookie(document.cookie);
          options.body = JSON.stringify(payload);
        }
        const r = await fetch(u, options);
        phase = "HTTP " + r.status;
        if (!r.ok)
          throw Error(phase + ([401, 403].includes(r.status) ? " \xB7 Check session and permissions." : ""));
        let data;
        try {
          data = await r.json();
        } catch {
          throw Error(phase + " \xB7 Invalid JSON. Check the session.");
        }
        if (!object(data)) throw Error("Expected a single API response.");
        if (data.status != null && data.status !== "success" || Number(data.http_status) >= 400 || Number(data.error) < 0)
          throw Error(
            "API rejected the request" + (Number.isInteger(data.error) ? " (" + data.error + ")" : "") + "."
          );
        if (scope && data.vdom != null && scope !== data.vdom)
          throw Error("Response VDOM mismatch. Data withheld.");
        if (!writing && data.results == null) throw Error("No results field in response.");
        if (writing && data.status !== "success") throw Error("No success acknowledgement.");
        report(path, phase);
        return data;
      } catch (e) {
        const message = controller.signal.aborted ? "Request canceled or timed out." : e instanceof TypeError ? "Network error or login redirect." : e.message;
        report(path, message);
        throw Error(path + " \xB7 " + message);
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
      }
    }
    async function list2(path, params = {}, paged = path.startsWith("cmdb/")) {
      const rows = [], notes = [], seen = /* @__PURE__ */ new Set();
      let scopeVerified = !!scope, start = 0, revision, version;
      for (let i = 0; i < 50; i++) {
        let d;
        try {
          d = await request(path, paged ? { ...params, start, count: 500 } : params);
        } catch (e) {
          if (!i || e.message.includes("mismatch")) throw e;
          notes.push(e.message);
          break;
        }
        if (!Array.isArray(d.results) || !d.results.every(object)) {
          if (!i) throw Error(path + " \xB7 Expected a list of records.");
          notes.push("Unexpected page format.");
          break;
        }
        if (i && revision && d.revision && d.revision !== revision) {
          notes.push("Configuration changed while reading. Refresh.");
          break;
        }
        if (i === 0) {
          revision = d.revision;
          version = d.version;
        }
        scopeVerified = scopeVerified && d.vdom === scope;
        if (i && d.version && version && version !== d.version)
          throw Error("Firmware changed during read.");
        const page = d.results;
        if (paged) {
          const identity = JSON.stringify(page.map((r) => r.policyid ?? r["q_origin_key"] ?? r));
          if (seen.has(identity)) {
            notes.push("Server repeated a page.");
            break;
          }
          seen.add(identity);
        }
        rows.push(...page);
        const total = Number(d.matched_count ?? d.total ?? d.total_count);
        const next = Number(d.next_idx);
        const more = [true, 1, "true", "1"].includes(d.limit_reached) || total > rows.length || paged && d.limit_reached == null && !Number.isFinite(total) && page.length === 500;
        if (!more) break;
        if (!paged || !page.length || i === 49) {
          notes.push("More records may exist.");
          break;
        }
        if (Number.isFinite(next) && next > start) start = next;
        else start += page.length;
      }
      return { rows, notes, scopeVerified, version };
    }
    return { request, list: list2, scope, signal };
  }

  // src/launch.js
  function guiCandidate() {
    const { protocol, origin, pathname } = location;
    if (!/^https?:$/.test(protocol) || /^\/(?:ng\/)?(?:login(?:check|\.html?)?|logout|remote|sslvpn|api)(?:\/|$)/i.test(pathname) || document.querySelector('form[action*="logincheck"]'))
      return false;
    const prefix = origin + "/api/v2/";
    if (performance.getEntriesByType("resource").some(
      ({ name, initiatorType }) => (initiatorType === "fetch" || initiatorType === "xmlhttprequest") && name.startsWith(prefix) && /^(?:monitor\/system\/(?:status|resource|available-interfaces|firmware)|cmdb\/system\/(?:global|interface))(?:[/?]|$)/.test(
        name.slice(prefix.length)
      )
    ))
      return true;
    const menu = document.querySelector("nu-nav-entry");
    if (menu && document.getElementById("ng1-app")) return true;
    const branded = /\bFortiGate\b/i.test(document.title);
    if (!branded && !menu) return false;
    if (branded && (menu || /^\/ng\//.test(pathname) || document.querySelector("f-icon, .ftnt-device-fortinet")))
      return true;
    return [...document.scripts].some(
      (s) => s.src.startsWith(origin + "/") && /^\/(?:[a-f0-9]{32}|static)\/runtime\.js(?:[?#]|$)/i.test(s.src.slice(origin.length))
    );
  }
  function fortiGateStatus(data) {
    if (data?.status !== "success" || !object(data.results) || typeof data.version !== "string" || !/^v?\d+\.\d+\.\d+\b/.test(data.version))
      return false;
    const r = data.results;
    const model = r.model_name || r.model || r.platform || "";
    const serial = data.serial || r.serial;
    if (typeof model !== "string") return false;
    if (/^FortiGate(?:\b|VM|\d)/i.test(model)) return true;
    return !/^Forti/i.test(model) && typeof serial === "string" && /^FG[A-Z0-9]{8,}$/i.test(serial);
  }

  // src/cli.js
  var commands = {
    system: ["get system status", "get system global", "get system settings"],
    arp: ["get system arp", "diag ip arp list"],
    ntp: ["show system ntp", "diag sys ntp status", "diag sys dayst-info"],
    vpn: ["get vpn ipsec stats crypto"]
  };
  var allowed = new Set(Object.values(commands).flat());
  var named = [
    "show vpn ipsec phase1-interface",
    "show vpn ipsec phase2-interface",
    "get vpn ike gateway",
    "get vpn ipsec tunnel name"
  ];
  function vpnCommand(i, name) {
    if (!named[i] || typeof name !== "string" || !/^[a-zA-Z0-9_][a-zA-Z0-9_.: -]{0,78}$/.test(name) || name !== name.trim())
      return "";
    return named[i] + " " + (name.includes(" ") ? '"' + name + '"' : name);
  }
  function isNamed(cmd) {
    return named.some(
      (p, i) => cmd.startsWith(p + " ") && vpnCommand(i, cmd.slice(p.length + 1).replace(/^"|"$/g, "")) === cmd
    );
  }
  function clean(s) {
    return s.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "").replace(/\r\n?/g, "\n").replace(/[\x01-\x08\x0B-\x1F\x7F]/g, "");
  }
  function redact(s) {
    return s.split("\n").map(
      (line) => /\b(?:psksecret\w*|password\w*|passwd|private[-_ ]?key|secret|authpwd|privpwd|key|sk_[a-z]+)\b/i.test(
        line
      ) || /\bENC\s+\S+/.test(line) ? "[sensitive line hidden]" : line
    ).join("\n");
  }
  function prompt(s, hostname) {
    const m = /(?:^|[\n\0])([^\s\0#\$()]{1,128})(?:\s+\(([^()\n]{1,100})\))?[ \t]*[#$][ \t\0\n]*$/.exec(
      s
    );
    return m && (!hostname || m[1] === hostname) ? { index: m.index, host: m[1], domain: m[2] || "" } : null;
  }
  function vdomMode(...values) {
    let disabled = false;
    for (const value of values) {
      const mode = String(value ?? "").trim().toLowerCase();
      if (/^(?:1|true|enable[d]?|multi(?:ple|-vdom)?|split(?:-task|-vdom)?)$/.test(mode))
        return "enabled";
      if (/^(?:0|false|disable[d]?|no-vdom)$/.test(mode)) disabled = true;
    }
    return disabled ? "disabled" : void 0;
  }
  function scopeConflict(scope, domain, mode) {
    if (!scope) return false;
    if (domain) return domain !== scope;
    return scope !== "root" || mode === "enabled";
  }
  var ConsoleQueue = class {
    constructor({
      hostname = "",
      scope = "",
      vdom = {},
      signal,
      timeout = 16e3,
      state = () => {
      }
    } = {}) {
      Object.assign(this, { hostname, scope, vdom, signal, timeout, state });
      this.tail = Promise.resolve();
      signal?.addEventListener("abort", () => this.dispose(), { once: true });
    }
    run(command, signal) {
      if (!allowed.has(command) && !isNamed(command))
        return Promise.reject(Error("Command is not on the diagnostic list."));
      const task = this.tail.then(() => this.exchange(command, signal));
      this.tail = task.catch(() => {
      });
      return task;
    }
    dispose() {
      this.disposed = true;
      this.cancel?.();
      this.drop();
    }
    drop() {
      const s = this.socket;
      this.socket = null;
      this.hint = null;
      if (s && s.readyState < 2) s.close();
    }
    async exchange(cmd, signal) {
      if (this.disposed || this.signal?.aborted || signal?.aborted) throw Error("CLI canceled");
      if (location.protocol !== "https:") throw Error("Use the HTTPS management page for CLI.");
      if (!this.socket || this.socket.readyState !== 1) {
        this.state("Connecting");
        this.drop();
        const ws2 = new WebSocket("wss://" + location.host + "/ws/cli/open?cols=500&rows=500");
        this.socket = ws2;
        ws2.binaryType = "arraybuffer";
        ws2.addEventListener("close", () => {
          if (this.socket === ws2) {
            this.hint = null;
            this.socket = null;
            this.state("Disconnected");
          }
        });
      }
      const ws = this.socket;
      return new Promise((resolve, reject) => {
        let text = "", sent = false, done = false, grace, processing = Promise.resolve();
        const decoder = new TextDecoder();
        const finish = (error, result) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          clearTimeout(grace);
          signal?.removeEventListener("abort", this.cancel);
          this.cancel = null;
          for (const [k, fn] of Object.entries(handlers)) ws.removeEventListener(k, fn);
          if (error) {
            this.drop();
            this.state("Closed");
            reject(Error(error));
          } else resolve(result);
        };
        const send = () => {
          if (done || sent) return;
          const context = this.hint?.domain;
          if (isNamed(cmd) && (!this.scope || scopeConflict(this.scope, context, this.vdom.mode)))
            return finish("CLI context does not confirm this VDOM. Tunnel diagnostics stopped.");
          if (isNamed(cmd) && !this.hint)
            return finish("CLI prompt was not confirmed. Tunnel diagnostics stopped.");
          text = "";
          sent = true;
          try {
            ws.send(cmd + " \n");
            this.state("Waiting for output");
          } catch {
            finish("CLI send failed.");
          }
        };
        const onOpen = () => {
          if (this.hint) send();
          else grace = setTimeout(send, isNamed(cmd) ? 2500 : 450);
        };
        const read = async (data) => {
          if (done) return;
          if (data instanceof Blob) data = await data.arrayBuffer();
          if (done) return;
          text += typeof data === "string" ? data : decoder.decode(data, { stream: true });
          if (text.length > 2e6)
            return finish("Output exceeded the two-million-character limit. Use the native console.");
          const t = clean(text);
          const tail = prompt(t, this.hostname);
          if (!tail) return;
          this.hint = tail;
          if (!sent) {
            send();
            return;
          }
          let body = t.slice(0, tail.index).replace(/\0/g, "").trim();
          if (!body) return;
          if (body.startsWith(cmd)) body = body.slice(cmd.length).trim();
          if (!body) body = "Command completed without output.";
          if (cmd === "get system status" || cmd === "get system global") {
            const mode = /^[ \t]*(?:Virtual domain configuration|vdom-mode)[ \t]*:[ \t]*(\S+)/im.exec(
              body
            );
            this.vdom.mode = vdomMode(mode?.[1]) ?? this.vdom.mode;
          }
          this.state("Connected");
          finish(null, { body: redact(body), domain: tail.domain, host: tail.host });
        };
        const handlers = {
          open: onOpen,
          message: (e) => {
            processing = processing.then(() => read(e.data)).catch(() => finish("Could not decode CLI response."));
          },
          close: () => finish("CLI connection closed."),
          error: () => finish("CLI unavailable. Check the session and CLI permissions.")
        };
        const timer = setTimeout(
          () => finish("CLI timeout. The prompt or transport may differ."),
          this.timeout
        );
        this.cancel = () => finish("CLI canceled");
        signal?.addEventListener("abort", this.cancel, { once: true });
        for (const [k, fn] of Object.entries(handlers)) ws.addEventListener(k, fn);
        if (ws.readyState === 1) onOpen();
      });
    }
  };
  var states = {
    0: "NONE",
    1: "INCOMPLETE",
    2: "REACHABLE",
    4: "STALE",
    8: "DELAY",
    16: "PROBE",
    32: "FAILED",
    64: "NOARP",
    128: "PERMANENT"
  };
  function parseOutput(cmd, body) {
    const rows = [];
    for (const raw of body.split("\n")) {
      const line = raw.trim();
      if (commands.system.includes(cmd)) {
        const i = line.indexOf(":");
        if (i > 0) rows.push({ Property: line.slice(0, i).trim(), Value: line.slice(i + 1).trim() });
      } else if (cmd === commands.arp[0]) {
        const m = /^(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(.+)$/.exec(line);
        if (m) rows.push({ Address: m[1], "Age (min)": m[2], MAC: m[3], Interface: m[4] });
      } else if (cmd === commands.arp[1]) {
        const ip = line.match(/\b\d+\.\d+\.\d+\.\d+\b/);
        if (ip) {
          const row = Object.fromEntries([...line.matchAll(/(\w+)=([^\s]+)/g)].map((m) => [m[1], m[2]]));
          rows.push({
            Address: ip[0],
            Interface: row.ifname || row.dev,
            MAC: line.match(/(?:[\da-f]{2}:){5}[\da-f]{2}/i)?.[0],
            State: states[parseInt(row.state, 16)] || row.state,
            Use: row.use,
            Confirm: row.confirm,
            Update: row.update,
            Ref: row.ref
          });
        }
      } else if (cmd === commands.vpn[0]) {
        const m = /^([\w-]+):\s+(\d+)\s+(\d+)$/.exec(line);
        if (m)
          rows.push({ Algorithm: m[1], "Encrypted / generated": m[2], "Decrypted / validated": m[3] });
      }
    }
    return rows;
  }

  // src/view.js
  function display(x) {
    if (x == null || x === "") return "\u2014";
    if (Array.isArray(x)) return x.map(display).join(", ") || "\u2014";
    if (typeof x === "object") return typeof x.name === "string" ? x.name : JSON.stringify(x);
    return String(x);
  }
  function el(tag, cls, ...children) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    for (const child of children.flat()) {
      if (child == null || child === false) continue;
      n.append(child instanceof Node ? child : display(child));
    }
    return n;
  }
  function button(label, action, cls = "") {
    const b = el("button", cls, label);
    b.type = "button";
    b.addEventListener("click", action);
    return b;
  }
  function field(text, value = "") {
    const f = el("input");
    f.placeholder = text;
    f.value = value;
    f.autocomplete = "off";
    f.setAttribute("aria-label", text);
    return f;
  }
  function note(msg, type = "warn") {
    return el("div", "notice " + type, msg);
  }
  function details(title, ...parts) {
    return el("details", "", el("summary", "", title), ...parts);
  }
  function badge(value) {
    const s = display(value);
    const tone = /^(up|accept|enable|enabled|true|reachable|success|synchronized)$/i.test(s) ? "good" : /^(down|deny|drop|failed|false|unreachable|error)$/i.test(s) ? "bad" : "dim";
    return el("span", "badge " + tone, s);
  }
  var facts = (items) => el(
    "div",
    "facts",
    items.map(([a, b]) => el("div", "", el("small", "", a), el("strong", "", display(b))))
  );
  function card(title, ...parts) {
    return el("section", "", el("h3", "", title), ...parts);
  }
  function warnings(result, scope) {
    const notes = result.notes.map((t) => note("Partial results \xB7 " + t));
    if (scope && !result.scopeVerified)
      notes.push(
        note("The response did not confirm the requested VDOM. Verify scope in the native GUI.")
      );
    return notes;
  }
  async function fill(panel, loader) {
    panel.replaceChildren(el("p", "muted", "Loading\u2026"));
    try {
      const r = await loader();
      panel.replaceChildren(...Array.isArray(r) ? r : [r]);
    } catch (e) {
      panel.replaceChildren(note(e.message, "error"));
    }
  }
  function grid(rows, {
    columns,
    render = {},
    custom = false,
    labels = {},
    extra = [],
    limit = 40,
    search = true,
    cellText = (r, k) => display(r[k])
  } = {}) {
    if (!rows.length) return el("p", "empty", "No records returned.");
    const keys = /* @__PURE__ */ new Set();
    rows.forEach((row) => Object.keys(row).forEach((k) => keys.add(k)));
    const defaults = columns || [...keys];
    const all = [.../* @__PURE__ */ new Set([...defaults, ...keys])];
    const box = el("div", "grid"), tools = el("div", "gridtools"), body = el("div", "scroll"), foot = el("div", "foot");
    const input = field("Filter rows");
    input.type = "search";
    let active = [...defaults], offset = 0, sort = "", asc = true;
    const name = (k) => Object.hasOwn(labels, k) ? labels[k] : k;
    const collate = new Intl.Collator(void 0, { numeric: true, sensitivity: "base" });
    const draw = () => {
      const q = input.value.trim().toLowerCase();
      const filtered = q ? rows.filter((row) => active.some((k) => cellText(row, k).toLowerCase().includes(q))) : rows.slice();
      if (sort)
        filtered.sort((a, b) => collate.compare(cellText(a, sort), cellText(b, sort)) * (asc ? 1 : -1));
      const tr = el("tr");
      for (const k of active) {
        const b = button(
          name(k) + (sort === k ? asc ? " \u2191" : " \u2193" : ""),
          () => {
            asc = sort !== k || !asc;
            sort = k;
            offset = 0;
            draw();
          },
          "header"
        );
        tr.append(el("th", "", b));
      }
      extra.forEach(([n2]) => tr.append(el("th", "", n2)));
      const tbody = el("tbody");
      for (const row of filtered.slice(offset, offset + limit)) {
        const line = el("tr");
        for (const k of active) {
          const value = Object.hasOwn(row, k) ? row[k] : void 0;
          const out = Object.hasOwn(render, k) ? render[k](value, row) : display(value);
          line.append(el("td", "", out ?? "\u2014"));
        }
        for (const [, fn] of extra) line.append(el("td", "", fn(row)));
        tbody.append(line);
      }
      body.replaceChildren(el("table", "", el("thead", "", tr), tbody));
      const n = filtered.length;
      foot.replaceChildren(
        el(
          "span",
          "muted",
          n ? offset + 1 + "\u2013" + Math.min(offset + limit, n) + " of " + n : "No matches"
        )
      );
      if (n > limit) {
        const prev = button("Previous", () => {
          offset = Math.max(0, offset - limit);
          draw();
        });
        const next = button("Next", () => {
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
      let options = function() {
        picker.replaceChildren(
          el(
            "div",
            "row",
            button("Default", () => set(defaults)),
            button("All columns", () => set(all))
          )
        );
        const opts = el("div", "checks");
        for (const k of all) {
          const chk = el("input");
          chk.type = "checkbox";
          chk.checked = active.includes(k);
          chk.onchange = () => {
            if (!chk.checked && active.length === 1) {
              chk.checked = true;
              return;
            }
            active = all.filter((v) => v === k ? chk.checked : active.includes(v));
            if (!active.includes(sort)) sort = "";
            offset = 0;
            draw();
          };
          opts.append(el("label", "", chk, name(k)));
        }
        picker.append(opts);
      };
      const picker = el("div", "picker");
      const set = (arr) => {
        active = arr.slice();
        offset = 0;
        sort = "";
        options();
        draw();
      };
      options();
      picker.hidden = true;
      tools.append(
        button("Columns", () => {
          picker.hidden = !picker.hidden;
        })
      );
      box.append(tools, picker);
    } else if (search) box.append(tools);
    box.append(body, foot);
    draw();
    return box;
  }
  function showResult(ctx, cmd, body, r) {
    const raw = el("pre", "", r.body);
    const denied = /^(?:command fail\b|command parse error\b|unknown (?:command|action)\b|permission denied\b|access denied\b)/im.test(
      r.body
    );
    body.append(el("p", "muted", "CLI prompt \xB7 " + r.host + (r.domain ? " \xB7 " + r.domain : "")));
    if (scopeConflict(ctx.scope, r.domain, ctx.cli.vdom.mode))
      body.append(note("The CLI prompt does not confirm the selected REST VDOM."));
    const parsed = denied ? [] : parseOutput(cmd, r.body);
    if (parsed.length)
      body.append(grid(parsed), details("Original output \xB7 sensitive lines filtered", raw));
    else body.append(raw);
    return !denied;
  }
  function commandList(ctx, list2, signal) {
    const out = el("div", "commands");
    const commands2 = [...new Set(list2.filter(Boolean))];
    if (!commands2.length) {
      out.append(note("No eligible command. Check the configured object names."));
      return out;
    }
    const progress = el("p", "hint");
    progress.setAttribute("role", "status");
    out.append(progress);
    const items = commands2.map((cmd) => {
      const status = el("span", "badge dim", "Queued");
      const body = el("div", "result");
      out.append(el("div", "cmd", el("code", "", cmd), status), body);
      return { cmd, status, body };
    });
    const canceled = () => ctx.signal.aborted || signal?.aborted;
    async function collect() {
      let completed = 0;
      for (const [i, { cmd, status, body }] of items.entries()) {
        if (canceled()) return;
        progress.textContent = "Reading diagnostics \xB7 " + (i + 1) + " of " + items.length;
        status.textContent = "Reading\u2026";
        try {
          const r = await ctx.cli.run(cmd, signal);
          if (canceled()) return;
          const ok = showResult(ctx, cmd, body, r);
          status.textContent = ok ? "Received" : "Rejected";
          status.className = ok ? "badge good" : "badge bad";
          if (ok) completed++;
        } catch (e) {
          if (canceled()) return;
          status.textContent = "Unavailable";
          status.className = "badge bad";
          body.append(note(e.message, "error"));
          for (const item of items.slice(i + 1)) item.status.textContent = "Skipped";
          break;
        }
      }
      progress.textContent = "Automatic diagnostics \xB7 " + completed + " of " + items.length + " received";
    }
    collect();
    return out;
  }

  // src/modules.js
  function system(ctx, panel) {
    const info = ctx.info || {}, r = info.results || {};
    panel.append(
      facts([
        ["Hostname", r.hostname],
        ["FortiOS", info.version],
        ["Build", info.build],
        ["REST VDOM", ctx.scope || "Session default"]
      ])
    );
    if (ctx.error) panel.append(note(ctx.error, "error"));
    panel.append(card("System diagnostics", commandList(ctx, commands.system)));
    const entries = [
      "model_name",
      "model_number",
      "model",
      "platform",
      "opmode",
      "timezone",
      "uptime",
      "virtual_domain",
      "ha_mode",
      "current_time"
    ];
    const values = entries.filter((k) => r[k] != null).map((k) => ({ Property: k, Value: r[k] }));
    if (values.length) panel.append(card("Device details", grid(values, { search: false })));
  }
  function arp(ctx, panel) {
    panel.append(card("Neighbor diagnostics", commandList(ctx, commands.arp)));
  }
  function withPart(panel, title, loader) {
    const slot = el("div");
    panel.append(card(title, slot));
    return fill(slot, loader);
  }
  function ntp(ctx, panel) {
    const part = (title, path, fn) => withPart(panel, title, async () => {
      const d = await ctx.api.request(path);
      if (!object(d.results) && !Array.isArray(d.results)) throw Error("Unrecognized NTP data.");
      const result = fn(d.results);
      return ctx.scope && !d.vdom ? [note("Response did not confirm VDOM."), result] : result;
    });
    const waiting = [
      part("Clock", "monitor/system/time", (r) => {
        const t = Number(r.time);
        if (!Number.isFinite(t) || t <= 0) throw Error("Device clock unavailable.");
        return facts([
          ["Device time \xB7 UTC", new Date(t * (t < 1e12 ? 1e3 : 1)).toISOString()],
          ["Reported timezone", r.timezone ?? r.tz]
        ]);
      }),
      part("NTP servers", "monitor/system/ntp/status", (r) => {
        const list2 = Array.isArray(r) ? r : r.servers;
        if (!Array.isArray(list2) || !list2.every(object)) throw Error("Unknown server list format.");
        return grid(list2, {
          columns: ["server", "ip", "version", "reachable"],
          custom: true,
          render: { reachable: (x) => badge(x === true ? "Reachable" : x === false ? "Unreachable" : x) }
        });
      }),
      part("Configuration", "cmdb/system/ntp", (r) => {
        if (!object(r)) throw Error("Expected an NTP configuration object.");
        return facts([
          ["Server mode", r["server-mode"]],
          ["Sync", r.ntpsync],
          ["Type", r.type],
          ["Interval", r.syncinterval]
        ]);
      })
    ];
    panel.append(card("Time diagnostics", commandList(ctx, commands.ntp)));
    return Promise.all(waiting);
  }
  var listView = async (ctx, path, opts, query = {}) => {
    const result = await ctx.api.list(path, query);
    return [...warnings(result, ctx.scope), grid(result.rows, opts)];
  };
  var ruleLabels = {
    policyid: "ID",
    srcintf: "From",
    dstintf: "To",
    srcaddr: "Source",
    dstaddr: "Destination",
    logtraffic: "Log",
    intf: "Interface",
    service: "Services",
    nat: "NAT"
  };
  function ruleColumns() {
    const render = { status: badge, action: badge };
    for (const k of ["srcaddr", "dstaddr", "service"]) {
      render[k] = (v, r) => (r[k + "-negate"] === "enable" ? "EXCEPT  " : "") + display(v);
    }
    render.intf = (v, r) => display(v) + (r["ha-mgmt-intf-only"] === "enable" ? " \xB7 HA management" : "");
    return { custom: true, labels: ruleLabels, render };
  }
  function firewall(ctx, panel) {
    return withPart(
      panel,
      "Firewall policies",
      () => listView(
        ctx,
        "cmdb/firewall/policy",
        {
          ...ruleColumns(),
          columns: [
            "policyid",
            "status",
            "name",
            "srcintf",
            "dstintf",
            "srcaddr",
            "dstaddr",
            "service",
            "action",
            "nat",
            "schedule",
            "logtraffic",
            "comments"
          ]
        },
        { datasource: 1 }
      )
    );
  }
  function autoRules(x) {
    if (!object(x)) throw Error("Unexpected automatic policy format.");
    const rows = [];
    for (const [group, policies] of Object.entries(x)) {
      if (!Array.isArray(policies) || !policies.every(object))
        throw Error("Unknown automatic rule group.");
      for (const r of policies) {
        const fmt = (v, f) => Array.isArray(v) ? v.map((x2) => object(x2) ? f(x2) : display(x2)).join(", ") : display(v);
        rows.push({
          Group: group,
          From: display(r.from_zone),
          Source: fmt(r.source, (x2) => x2.start && x2.end ? x2.start + " \u2013 " + x2.end : display(x2)),
          Services: fmt(r.services, (x2) => {
            const a = x2.dst_port_start, b = x2.dst_port_end;
            return display(x2.proto_name ?? x2.protocol) + (a != null ? " " + a + (b != null && b !== a ? "\u2013" + b : "") : "");
          }),
          Action: r.action
        });
      }
    }
    return grid(rows, { render: { Action: badge } });
  }
  function local(ctx, panel) {
    const waiting = ["", "6"].map(
      (s) => withPart(
        panel,
        "Custom IPv" + (s || "4") + " policies",
        () => listView(ctx, "cmdb/firewall/local-in-policy" + s, {
          ...ruleColumns(),
          columns: [
            "policyid",
            "status",
            "intf",
            "srcaddr",
            "dstaddr",
            "service",
            "action",
            "schedule",
            "comments"
          ]
        })
      )
    );
    waiting.push(
      withPart(panel, "Automatic local-in rules", async () => {
        const d = await ctx.api.request("monitor/firewall/local-in");
        const nodes = [autoRules(d.results)];
        if (ctx.scope && !d.vdom) nodes.unshift(note("Response did not confirm VDOM."));
        if (d.limit_reached === true)
          nodes.unshift(note("Only part of the automatic rule list was returned."));
        return nodes;
      })
    );
    return Promise.all(waiting);
  }

  // src/vpn.js
  var actions = {
    up: ["Bring up", "ipsec/tunnel_up", "Starts negotiation for the selected Phase 2."],
    down: ["Bring down", "ipsec/tunnel_down", "Can interrupt traffic on this selector."],
    reset: ["Reset statistics", "ipsec/tunnel_reset_stats", "Clears the tunnel traffic counters."],
    clear: [
      "Reset Phase 1",
      "ike/clear",
      "Clears IKE for this tunnel and interrupts all its selectors. Reconnection depends on FortiOS and the peer."
    ],
    phase2: [
      "Reset Phase 2",
      null,
      "Takes only this selector down, then requests Up after verification. Traffic may be interrupted. Keep this tab open until recovery is verified."
    ]
  };
  var list = (x) => Array.isArray(x) ? x.filter(object) : [];
  var validName = (x) => typeof x === "string" && x.length <= 128 && x.trim() === x && x.length > 0 && !/[\x00-\x1f\x7f]/.test(x);
  var validSerial = (x) => (typeof x === "number" || typeof x === "string" && /^\d+$/.test(x)) && Number.isSafeInteger(Number(x)) && Number(x) >= 0;
  function phase2(v) {
    if (!Array.isArray(v)) return "Unknown";
    if (!v.length) return "No selectors";
    const up = v.filter((p) => p?.status === "up").length, down = v.filter((p) => p?.status === "down").length;
    if (up === v.length) return "Up";
    if (down === v.length) return "Down";
    return up + " up \xB7 " + down + " down" + (v.length - up - down ? " \xB7 " + (v.length - up - down) + " unknown" : "");
  }
  function bytes(n) {
    if (n == null || n === "" || !Number.isFinite(Number(n))) return "\u2014";
    let v = Number(n), i = 0;
    while (v >= 1e3 && i < 4) {
      v /= 1e3;
      i++;
    }
    const x = el(
      "span",
      "",
      v.toLocaleString("en", { maximumFractionDigits: 2 }) + " " + ["B", "KB", "MB", "GB", "TB"][i]
    );
    x.title = n + " bytes";
    return x;
  }
  var count = (v) => v == null || v === "" || !Number.isFinite(+v) ? "Unknown" : +v > 0 ? "Up" : +v === 0 ? "Down" : "Unknown";
  function logLink(name, scope, title) {
    const u = new URL("/log/event-log", location.origin);
    u.searchParams.set("tab", "logs");
    u.searchParams.set("type", "vpn");
    if (scope) u.searchParams.set("vdom", scope);
    u.searchParams.set("filter", JSON.stringify({ vpntunnel: "= " + name }));
    const a = el("a", "", title);
    a.href = u.href;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  }
  var identityKeys = [
    "parent",
    "type",
    "tun_id",
    "tun_id6",
    "dialup_index",
    "username",
    "peerid",
    "peer_id",
    "rgwy",
    "rgwy6",
    "rport"
  ];
  function tunnelIdentity(r, parents = /* @__PURE__ */ new Map()) {
    const name = validName(r.name) ? r.name : "";
    const child = validName(r.parent) && r.parent !== name;
    const aggregate = !!name && parents.has(name);
    const indexed = validSerial(r.dialup_index);
    const dialup = child || aggregate || /^(dynamic|dial[-_ ]?up)$/i.test(r.type) || indexed && r.type !== "static" || r.parent != null && r.parent !== "" && !validName(r.parent);
    const profile = child ? r.parent : aggregate || !dialup ? name : "";
    const member = [r.username, r.peerid, r.peer_id].find(validName) || "";
    const addr = [r.rgwy, r.rgwy6].find((x) => validName(x) && x !== "0.0.0.0" && x !== "::") || "";
    const port = validSerial(r.rport) && +r.rport > 0 && +r.rport <= 65535 ? String(r.rport) : "";
    const endpoint = addr && port ? (addr.includes(":") ? "[" + addr + "]" : addr) + ":" + port : addr;
    let lock = "";
    if (aggregate)
      lock = "This is a shared Phase 1 profile. Select an individual session to make changes.";
    else if (dialup && !child)
      lock = "The configured Phase 1 profile was not reported. This entry is read-only.";
    else if (child && (!name || !member && !(addr && port)))
      lock = "Peer details are insufficient to verify this session. This entry is read-only.";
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
      index: dialup && indexed ? String(r.dialup_index) : ""
    };
  }
  function parentNames(rows) {
    const parents = /* @__PURE__ */ new Map();
    for (const r of rows) {
      if (validName(r.parent) && r.parent !== r.name)
        parents.set(r.parent, (parents.get(r.parent) || 0) + 1);
    }
    return parents;
  }
  function sessionLabel(id2) {
    if (id2.aggregate) return "Shared profile";
    return "Session" + (id2.index ? " #" + id2.index : "") + " \xB7 " + display(id2.name);
  }
  function identityFacts(id2) {
    if (!id2.dialup || id2.aggregate) return null;
    const fields = [
      ["Phase 1 profile", id2.profile || "Unconfirmed"],
      ["Session" + (id2.index ? " #" + id2.index : ""), id2.name],
      ["Member / Peer ID", id2.member],
      ["Remote gateway", id2.endpoint]
    ];
    return el(
      "div",
      "identity-facts",
      fields.map(
        ([label, value]) => el("div", "", el("small", "", label), el("strong", "", display(value)))
      )
    );
  }
  function stacked(primary, secondary) {
    return el("div", "stacked", primary, secondary ? el("small", "", secondary) : null);
  }
  function match(snapshot, r, p) {
    if (!snapshot.scopeVerified || snapshot.notes.length)
      throw Error("A complete, VDOM-confirmed inventory is required.");
    const same = snapshot.rows.filter((x) => x.name === r.name);
    if (!validName(r.name) || same.length !== 1 || identityKeys.some((k) => same[0][k] !== r[k]))
      throw Error("Tunnel missing, changed or ambiguous. Refresh the inventory.");
    const { lock } = tunnelIdentity(same[0], parentNames(snapshot.rows));
    if (lock) throw Error(lock);
    if (!p) return same[0];
    const selectors = list(same[0].proxyid).filter(
      (x) => x.p2name === p.p2name && Number(x.p2serial) === Number(p.p2serial) && validSerial(x.p2serial)
    );
    if (!validName(p.p2name) || !validSerial(p.p2serial) || selectors.length !== 1 || JSON.stringify(selectors[0].proxy_src) !== JSON.stringify(p.proxy_src) || JSON.stringify(selectors[0].proxy_dst) !== JSON.stringify(p.proxy_dst))
      throw Error("Selector is missing or ambiguous.");
    return selectors[0];
  }
  function requireIdentity(info, fresh, scope) {
    if (!object(fresh.results) || fresh.version !== info.version || ["serial", "build"].some((k) => info[k] != null && fresh[k] !== info[k]) || info.results?.hostname && fresh.results.hostname !== info.results.hostname || fresh.vdom != null && fresh.vdom !== scope)
      throw Error("Device identity, build or scope changed. Refresh and verify the session.");
  }
  async function perform(ctx, r, p, action) {
    const { api, scope, info } = ctx;
    if (!Object.hasOwn(actions, action) || !scope || scope !== api.scope || !supported(info?.version) || location.protocol !== "https:")
      throw Error("Unsupported version, scope or connection.");
    const cycle = action === "phase2";
    if ((cycle || action === "up" || action === "down") !== !!p) throw Error("Invalid action target.");
    let sample;
    const active = () => {
      if (api.signal?.aborted || ctx.signal?.aborted) throw Error("Canceled.");
    };
    async function readTarget() {
      active();
      sample = await api.list(VPN);
      if (sample.version && sample.version !== info.version) throw Error("Firmware changed.");
      return match(sample, r, p);
    }
    async function preflight() {
      active();
      requireIdentity(info, await api.request(STATUS), scope);
      return readTarget();
    }
    const current = await preflight();
    if (p && (current.status !== p.status || current.status !== (action === "up" ? "down" : "up")))
      throw Error("Selector state changed. Review the latest state.");
    if (action === "clear" && count(current.connection_count) !== "Up")
      throw Error("Phase 1 is no longer active.");
    const payload = p ? { p1name: r.name, p2name: p.p2name, p2serial: Number(p.p2serial) } : action === "clear" ? { mkey: r.name } : { p1name: r.name };
    const send = (step) => {
      active();
      return api.request("monitor/vpn/" + actions[step][1], {}, payload);
    };
    const result = (confirmed, message) => ({ sample, confirmed, message });
    if (cycle) {
      const observe = async (status) => {
        for (const ms of [0, 350, 800, 1500]) {
          if (ms) await new Promise((resolve) => setTimeout(resolve, ms));
          const state = (await readTarget()).status;
          if (state === status) return true;
          if (state !== "up" && state !== "down") break;
        }
        return false;
      };
      ctx.reportAction?.("Reset Phase 2 \xB7 " + p.p2name + " \xB7 Waiting for Down\u2026", "info");
      await send("down");
      let down = false;
      try {
        down = await observe("down");
        if (!down)
          return result(
            false,
            "Down was not verified. No Up request was sent. Check the selector in the native monitor."
          );
        ctx.reportAction?.(
          "Reset Phase 2 \xB7 " + p.p2name + " \xB7 Down verified. Checking recovery\u2026",
          "info"
        );
        const next = await preflight();
        if (next.status === "up")
          return result(true, "Verified Down, then Up. The selector recovered independently.");
        if (next.status !== "down") throw Error("Selector state is unknown.");
        await send("up");
        if (await observe("up")) return result(true, "Verified Phase 2 transition \xB7 Up \u2192 Down \u2192 Up.");
        return result(
          false,
          "Down verified. Up is unverified. Traffic may still be interrupted. Check the native monitor."
        );
      } catch (e) {
        throw Error(
          (down ? "Down verified." : "Down accepted but unverified.") + " Recovery is unverified. The selector may still be down. " + e.message
        );
      }
    }
    await send(action);
    try {
      const after = await readTarget();
      if (p && after.status === action)
        return result(true, "Verified current selector state \xB7 " + action);
      if (action === "reset" && after.incoming_bytes != null && after.outgoing_bytes != null && Number(after.incoming_bytes) === 0 && Number(after.outgoing_bytes) === 0)
        return result(true, "Verified that both traffic counters now read zero.");
      if (action === "clear" && count(after.connection_count) === "Down")
        return result(true, "Phase 1 cleared. Reconnection depends on FortiOS and the peer.");
    } catch {
    }
    return result(
      false,
      "API accepted the operation. The new state is unverified. Check the native monitor before acting again."
    );
  }
  function confirmOperation(ctx, r, p, key) {
    if (ctx.busy || ctx.signal.aborted || ctx.stale) return;
    const [label, , impact] = actions[key], target = ctx.scope + "/" + r.name, subject = target + (p ? " \xB7 " + p.p2name + " #" + p.p2serial : "");
    const cancel = button("Cancel", () => dialog.close());
    const go = button(
      "Confirm " + label.toLowerCase(),
      async (e) => {
        if (!e.isTrusted || !dialog.open || ctx.busy || ctx.signal.aborted || ctx.stale) return;
        ctx.busy = true;
        ctx.stale = true;
        dialog.close();
        ctx.beforeAction?.();
        ctx.setBusy(true);
        ctx.reportAction("Checking the current target\u2026", "info");
        let sample;
        try {
          const result = await perform(ctx, r, p, key);
          sample = result.sample;
          ctx.stale = !result.confirmed;
          ctx.reportAction(
            label + " \xB7 " + subject + " \xB7 " + result.message,
            result.confirmed ? "ok" : "warn"
          );
        } catch (e2) {
          ctx.reportAction(
            label + " \xB7 " + subject + " \xB7 " + e2.message + " Check current state before retrying.",
            "error"
          );
        } finally {
          if (!ctx.signal.aborted) await ctx.refreshInventory(sample);
          ctx.busy = false;
          if (!ctx.signal.aborted) ctx.setBusy(false);
        }
      },
      "danger"
    );
    const dialog = el(
      "dialog",
      "confirmation",
      el("h2", "", label + " \xB7 " + r.name),
      note(impact),
      el("p", "", "Device \xB7 ", el("strong", "", location.host)),
      el("p", "", "VDOM / tunnel \xB7 ", el("strong", "", target)),
      identityFacts(tunnelIdentity(r)),
      p ? el("p", "", "Phase 2 \xB7 " + p.p2name + " / serial " + p.p2serial) : null,
      el("div", "row end", cancel, go)
    );
    dialog.addEventListener("close", () => dialog.remove(), { once: true });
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
      "operate"
    );
    try {
      if (!ctx.scope || !supported(ctx.info?.version) || location.protocol !== "https:" || ctx.stale || inventory.version && inventory.version !== ctx.info.version)
        throw Error("Requires HTTPS, a supported build and a verified REST VDOM. Refresh if stale.");
      match(inventory, r, p);
      if (key === "clear" && count(r.connection_count) !== "Up")
        throw Error("Reset requires an active Phase 1 connection.");
      if (key === "phase2" && p.status !== "up")
        throw Error("Reset requires an active selector. Use Bring up for a down selector.");
    } catch (e) {
      b.disabled = true;
      b.title = e.message;
    }
    return b;
  }
  function subnets(v) {
    if (!Array.isArray(v)) return display(v);
    return v.map(
      (x) => object(x) ? [x.subnet ?? x.ip ?? display(x), x.port ? "port " + x.port : "", x.protocol_name].filter(Boolean).join(" ") : display(x)
    ).join(", ") || "\u2014";
  }
  function tunnelDetails(ctx, snap, r) {
    const reads = new AbortController();
    const id2 = tunnelIdentity(r, parentNames(snap.rows));
    const cli = [vpnCommand(0, id2.profile)];
    if (!id2.aggregate) cli.push(vpnCommand(2, id2.name), vpnCommand(3, id2.name));
    const blocks = list(r.proxyid).map((p) => {
      const controls = el("div", "row");
      controls.append(op(ctx, snap, r, p, "phase2"));
      if (p.status === "up" || p.status === "down")
        controls.append(op(ctx, snap, r, p, p.status === "up" ? "down" : "up"));
      if (vpnCommand(1, p.p2name)) cli.push(vpnCommand(1, p.p2name));
      return el(
        "div",
        "selector",
        el("strong", "", "Phase 2 \xB7 " + display(p.p2name) + " \xB7 " + display(p.p2serial)),
        badge(p.status),
        el("p", "", "Local \xB7 " + subnets(p.proxy_src)),
        el("p", "", "Remote \xB7 " + subnets(p.proxy_dst)),
        controls
      );
    });
    const links = el("div", "row");
    if (id2.name && !id2.aggregate)
      links.append(logLink(id2.name, ctx.scope, id2.dialup ? "Session logs" : "VPN logs"));
    if (id2.profile && id2.dialup) links.append(logLink(id2.profile, ctx.scope, "Profile logs"));
    const diagnostics = details(
      "CLI diagnostics",
      snap.scopeVerified && ctx.scope ? commandList(ctx, cli, reads.signal) : note("The inventory did not confirm the VDOM. Tunnel commands were skipped.")
    );
    diagnostics.open = true;
    const panel = el(
      "div",
      "drill",
      identityFacts(id2),
      id2.lock ? note(id2.lock) : null,
      links,
      el(
        "div",
        "selector",
        el("strong", "", "Phase 1 \xB7 " + display(id2.name)),
        badge(id2.aggregate ? "Profile only" : count(r.connection_count)),
        el("div", "row", op(ctx, snap, r, null, "clear"), op(ctx, snap, r, null, "reset"))
      ),
      blocks.length ? blocks : note("Selector data unavailable."),
      diagnostics
    );
    const close = () => {
      reads.abort();
      dialog.close();
    };
    const dialog = el(
      "dialog",
      "wide",
      el("div", "row spread", el("h2", "", display(id2.profile || id2.name)), button("Close", close)),
      panel
    );
    ctx.host.append(dialog);
    dialog.addEventListener("cancel", () => reads.abort(), { once: true });
    dialog.addEventListener(
      "close",
      () => {
        reads.abort();
        if (ctx.beforeAction === close) ctx.beforeAction = null;
        dialog.remove();
      },
      { once: true }
    );
    dialog.showModal();
    ctx.beforeAction = close;
  }
  function vpn(ctx, panel) {
    const slot = el("div");
    panel.append(
      card("IPsec inventory", slot),
      card("Crypto diagnostics", commandList(ctx, commands.vpn))
    );
    ctx.refreshInventory = (sample) => fill(slot, async () => {
      const snap = sample ?? await ctx.api.list(VPN);
      const parts = warnings(snap, ctx.scope);
      if (ctx.stale)
        parts.push(
          note(
            "Operations are locked until the last outcome is reconciled. Check the native monitor before refreshing."
          )
        );
      if (snap.rows.some((r) => !Array.isArray(r.proxyid) || r.connection_count == null))
        parts.push(note("Some tunnels have incomplete phase information. These rows remain visible."));
      if (!snap.scopeVerified || !supported(ctx.info?.version) || location.protocol !== "https:")
        parts.push(
          note("Operations are locked. A supported build, HTTPS and a confirmed VDOM are required.")
        );
      const parents = parentNames(snap.rows);
      const records = new Map(snap.rows.map((r) => [r, tunnelIdentity(r, parents)]));
      if ([...records.values()].some((id2) => id2.dialup))
        parts.push(
          note(
            "Dial-up sessions share a Phase 1 profile. Match the session and member before a reset. Several peers can share a NAT address.",
            "info"
          )
        );
      const selectorNames = (r) => list(r.proxyid).map((p) => p.p2name).filter(validName).join(", ");
      parts.push(
        grid(snap.rows, {
          columns: [
            "name",
            "username",
            "connection_count",
            "proxyid",
            "incoming_bytes",
            "outgoing_bytes"
          ],
          custom: true,
          labels: {
            name: "Profile / session",
            parent: "Parent",
            rgwy: "Remote gateway",
            rport: "Remote port",
            dialup_index: "Dial-up index",
            username: "Member / gateway",
            connection_count: "Phase 1",
            proxyid: "Phase 2",
            incoming_bytes: "Incoming",
            outgoing_bytes: "Outgoing",
            creation_time: "Age (s)"
          },
          cellText: (r, k) => {
            const id2 = records.get(r);
            if (k === "name")
              return [id2.profile, id2.name, id2.index, id2.dialup ? sessionLabel(id2) : ""].join(" ");
            if (id2.aggregate && k === "connection_count") return "Profile only";
            if (id2.aggregate && k === "proxyid") return "";
            if (k === "username") return [id2.member, id2.endpoint].join(" ");
            if (k === "proxyid") return phase2(r.proxyid) + " " + selectorNames(r);
            if (k === "connection_count") return count(r.connection_count);
            return display(r[k]);
          },
          render: {
            name: (_, r) => {
              const id2 = records.get(r);
              return stacked(
                el("strong", "", id2.profile || "Profile unconfirmed"),
                id2.dialup ? sessionLabel(id2) : ""
              );
            },
            username: (_, r) => {
              const id2 = records.get(r);
              if (id2.aggregate) return id2.sessions + (id2.sessions === 1 ? " session" : " sessions");
              return stacked(id2.member || (id2.dialup ? "Member unavailable" : "\u2014"), id2.endpoint);
            },
            connection_count: (x, r) => {
              if (records.get(r).aggregate) return badge("Profile only");
              const b = badge(count(x));
              b.title = "Connections \xB7 " + display(x);
              return b;
            },
            proxyid: (x, r) => records.get(r).aggregate ? "\u2014" : stacked(badge(phase2(x)), selectorNames(r)),
            incoming_bytes: bytes,
            outgoing_bytes: bytes
          },
          extra: [["Inspect", (r) => button("Details", () => tunnelDetails(ctx, snap, r), "inspect")]]
        })
      );
      return parts;
    });
    return ctx.refreshInventory();
  }

  // src/main.js
  var id = "fg-magic-tools-v030";
  async function boot() {
    if (!guiCandidate()) return;
    const old = document.getElementById(id);
    if (old) {
      if (old.shadowRoot?.querySelector(".frame")) old.dispatchEvent(new Event("fgm-open"));
      return;
    }
    const pending = Symbol.for(id);
    if (document[pending]) return;
    const requested = new URL(location.href).searchParams.get("vdom");
    const scope = scopeOK(requested) ? requested : "";
    const controller = new AbortController();
    const cancel = () => controller.abort();
    document[pending] = true;
    window.addEventListener("pagehide", cancel, { once: true });
    let status;
    try {
      status = await client({ scope, signal: controller.signal, timeout: 6e3 }).request(STATUS);
    } catch {
      return;
    } finally {
      window.removeEventListener("pagehide", cancel);
      delete document[pending];
    }
    if (controller.signal.aborted || !fortiGateStatus(status) || !guiCandidate() || new URL(location.href).searchParams.get("vdom") !== requested || document.getElementById(id))
      return;
    mount(scope, status);
  }
  function mount(currentScope, initialStatus) {
    const host = document.createElement("div");
    host.id = id;
    const root = host.attachShadow({ mode: "open" });
    if ("adoptedStyleSheets" in root && "replaceSync" in CSSStyleSheet.prototype) {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(":host{all:initial!important;display:block!important;position:fixed!important;inset:0!important;z-index:2147483638!important;pointer-events:none!important;direction:ltr!important;color-scheme:light!important}*{box-sizing:border-box}[hidden]{display:none!important}.frame,.reopen,dialog{font:14px/1.48 Segoe UI,Arial,sans-serif;color:#172e40;pointer-events:auto;letter-spacing:normal;text-align:left}.frame{position:absolute;inset:4vh 3vw;max-width:1520px;margin:auto;display:grid;grid-template-columns:190px minmax(0,1fr);border-radius:13px;background:#f4f7fa;box-shadow:0 22px 88px #0a203c40,0 0 0 100vmax #0c203453;overflow:hidden}.reopen{position:absolute;right:22px;bottom:26px;background:#113a48;color:#fff;border:1px solid #426471;font-weight:600;border-radius:10px;box-shadow:0 5px 22px #06203835;padding:12px 25px}button,input{font:inherit;color:inherit;border:1px solid #ccd7df;border-radius:6px;background:#fff;padding:7px 12px;min-width:0}button,summary,a{cursor:pointer}button{display:inline-flex;align-items:center;justify-content:center;gap:7px;font-weight:600;font-size:13px;white-space:nowrap}button:hover:not(:disabled){background:#eaf7f5;color:#075c56;border-color:#64acaa}button:disabled{opacity:.52;cursor:default}:focus-visible{outline:3px solid #4296d7;outline-offset:2px}svg{width:18px;height:18px;stroke:currentColor;stroke-width:1.6;fill:none;stroke-linejoin:round;stroke-linecap:round;flex:none}aside{display:flex;flex-direction:column;min-height:0;overflow:auto;gap:8px;background:#102c3a;color:#e6f2f5;padding:0 12px}.brand{display:flex;align-items:center;gap:9px;margin:0 7px;height:69px;border-bottom:1px solid #2e4753;font-size:21px}.brand svg{width:28px;height:28px;color:#5bddbd}.navtitle,.stamp{color:#9db7c3;font-size:11px;letter-spacing:1.15px;margin:20px 9px 6px;font-weight:600}nav{display:grid;gap:4px;overflow:auto}nav :focus-visible{outline-offset:-3px}button.page{justify-content:flex-start;border:0;background:none;color:#d9e7ed;padding:12px 10px;font-size:14px;gap:10px;font-weight:500}button.page[aria-current=page]{background:#1e5159;color:#fff;box-shadow:inset 3px 0 #64dfbd}button.page[aria-current=page] svg{color:#68e5c2}.credits{margin:auto 6px 15px;border-top:1px solid #36515e;padding-top:13px}.stamp{margin:0 0 7px;color:#e6f2f5;font-size:12px;letter-spacing:.4px}.credits a{color:inherit;text-decoration:none}.credits .fork{display:inline-flex;align-items:center;gap:5px;font-size:15px;color:#7ee3cd;font-weight:700}.fork span,.source{font-size:12px;color:#bdd1dc;font-weight:400}.source{margin-top:4px;white-space:nowrap}.credits svg{width:13px;height:13px}.credits a:hover{color:#fff;text-decoration:underline}.work{display:flex;flex-direction:column;min-height:0;min-width:0}.top,.context,.row,.cmd,.gridtools,.foot,.pair,.selector{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.top,.context,.foot,.spread,.cmd,.pair{justify-content:space-between}.top,.context{padding:12px 24px}.top{background:#fff;border-bottom:1px solid #dae3eb;flex-wrap:nowrap;min-height:69px}.identity{display:flex;gap:12px;align-items:baseline;flex:1;min-width:0;overflow:hidden}.version,.device{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.version{font-size:16px}.device,.muted,.hint,.foot,small{color:#516779;font-size:13px}.lock{font-size:12px;font-weight:600;color:#096252;background:#e4f5ef;border-radius:20px;padding:5px 11px}.square{width:32px;height:32px;font-size:20px;font-weight:400}.scope,.scope label{display:flex;align-items:center;gap:8px;font-size:13px;color:#476175;font-weight:600;min-width:0}.scope input{width:158px;color:#143146;font-weight:400}.refresh svg{width:14px;height:14px}.heading{padding:6px 24px 14px}h2,h3,p{margin:0}h2{font-size:24px;letter-spacing:-.5px;line-height:1.3}h3{font-size:15px;margin-bottom:12px}.heading p{margin-top:4px}.content{overflow:auto;flex:1;padding:2px 24px 18px;overscroll-behavior:contain}.parts,.pageview{display:grid;gap:14px;grid-template-columns:minmax(0,1fr)}section,.facts{background:#fff;border:1px solid #dce4eb;border-radius:10px;overflow:hidden}section{padding:16px 18px}.facts{display:flex;flex-wrap:wrap;padding:15px 0;gap:12px 0}section .facts{border:none;padding:4px 0}.facts>div{flex:1;min-width:130px;padding:2px 18px;border-left:1px solid #e1e8ed;overflow-wrap:anywhere}.facts>div:first-child{border:0}.facts strong{display:block;font-size:16px;margin-top:3px}.cmd{padding:11px 0;border-top:1px solid #e3e9ef}.inspect{color:#006559;background:#ecf7f4;border-color:#b6dcd2;padding:5px 16px}pre,code{font:13px/1.5 Consolas,monospace;overflow-wrap:anywhere}pre{margin:6px 0;padding:14px;max-height:42vh;overflow:auto;background:#102b38;color:#e3f5f3;border-radius:7px;white-space:pre-wrap}.result:not(:empty){padding:0 0 15px}details{padding:10px 0}summary,a{font-weight:600;color:#006b67}summary{margin:0 0 3px}.diagnostics{background:#fff;padding:10px 24px;border-top:1px solid #dce4eb;max-height:35%;overflow:auto;font-size:13px}.pair{padding:5px 0;border-top:1px solid #e2eaf0;overflow-wrap:anywhere}.gridtools{margin:5px 0 12px}.gridtools input{width:min(290px,100%)}.scroll{overflow:auto;max-height:55vh;border:1px solid #dce4eb;border-radius:7px}table{border-spacing:0;width:100%;font-size:13px;line-height:1.42}th,td{text-align:left;padding:10px 12px;vertical-align:top;border-bottom:1px solid #e5edf1}th{position:sticky;top:0;white-space:nowrap;z-index:1;color:#435c70;background:#edf3f7}td{max-width:450px;min-width:70px;white-space:pre-line;overflow-wrap:anywhere}tr:last-child td{border-bottom:none}tbody tr:hover{background:#f3fcfa}.header{background:transparent;border:0;padding:0;font-size:12px;text-transform:capitalize}.foot{margin-top:9px}.foot span{margin-right:auto}.badge{display:inline-block;font-size:12px;font-weight:600;border-radius:5px;padding:3px 7px;white-space:nowrap}.good{color:#075f42;background:#dff6eb}.bad{color:#9e3223;background:#ffebe6}.dim{background:#eef2f6;color:#395162}.picker,.selector{padding:12px;background:#f4f7fa;margin:10px 0;border-radius:8px}.checks{margin-top:12px;display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));max-height:180px;overflow:auto;gap:8px;font-size:13px;overflow-wrap:anywhere}.checks label{display:flex;gap:6px;align-items:center;cursor:pointer}input[type=checkbox]{accent-color:#007563}.notice,.empty{padding:10px 14px;border-radius:7px;font-size:13px;background:#eaf4fa;color:#214e67;overflow-wrap:anywhere}section .notice,.result p{margin-bottom:10px}.warn{background:#fff2d6;color:#774508}.error{background:#fff0ed;color:#972a1d}.ok{color:#006044;background:#d9f5e7}.banner:not(:empty){margin:0 24px 10px}dialog{border:1px solid #c3d2da;padding:22px;border-radius:12px;width:min(460px,92vw);max-height:85vh;box-shadow:0 15px 70px #0f29394d}dialog::backdrop{background:#0a213980}dialog p,dialog .notice{margin:12px 0}dialog input{width:100%}.confirmation{overflow-wrap:anywhere}.wide{width:min(780px,94vw)}.end{justify-content:flex-end;margin-top:16px}.drill{margin-top:16px}.selector>.row{margin-left:auto}.selector p{flex-basis:100%;margin:0;overflow-wrap:anywhere}.operate,.danger{color:#aa3526;border-color:#e8b8ae}button.danger{background:#a62e1d;color:#fff}@media(max-width:900px){.frame{inset:1vh 1vw;grid-template-columns:minmax(0,1fr);grid-template-rows:auto minmax(0,1fr)}aside{display:block;min-width:0;padding:6px 10px}nav{display:flex;overscroll-behavior:contain}button.page{flex:none}.credits{margin:5px 0 0;padding-top:4px;display:flex;justify-content:space-between;align-items:center;gap:0 8px;flex-wrap:wrap}.stamp{margin:0;letter-spacing:0}.credits .fork{font-size:12px;gap:3px}.stamp,.fork span,.source{font-size:11px;margin:0}.brand,.navtitle{display:none}.top,.context,.heading,.content,.diagnostics{padding-left:13px;padding-right:13px}.top{min-height:54px;padding-block:8px}.identity{display:grid;gap:0}.scope input{width:95px}section{padding:12px}.lock{display:none}.context{gap:6px;padding-block:8px}.scope,.scope label{gap:4px}h2{font-size:20px}.heading p{display:none}.scope button,.refresh{padding:6px 8px}button.page{padding:9px}.heading{padding-block:4px 10px}}@media(max-width:450px){.credits svg{display:none}.refresh svg{display:none}.scope input{width:70px}.scope label{font-size:11px}.facts strong{font-size:14px}}.shield{position:absolute;inset:0;pointer-events:auto}.hint{margin:0 0 10px}.work>.notice{margin:0 24px 12px}.content[inert]{opacity:.45}.stacked{min-width:100px;overflow-wrap:anywhere}.stacked small,.identity-facts strong{display:block;margin-top:4px}.stacked small{font-size:12px}.identity-facts{display:grid;gap:10px 18px;grid-template-columns:repeat(auto-fit,minmax(min(145px,100%),1fr));padding:12px 14px;margin:10px 0;border:1px solid #d7e4ec;border-radius:8px;overflow-wrap:anywhere}dialog h2{overflow-wrap:anywhere}");
      root.adoptedStyleSheets = [sheet];
    } else root.append(el("style", "", ":host{all:initial!important;display:block!important;position:fixed!important;inset:0!important;z-index:2147483638!important;pointer-events:none!important;direction:ltr!important;color-scheme:light!important}*{box-sizing:border-box}[hidden]{display:none!important}.frame,.reopen,dialog{font:14px/1.48 Segoe UI,Arial,sans-serif;color:#172e40;pointer-events:auto;letter-spacing:normal;text-align:left}.frame{position:absolute;inset:4vh 3vw;max-width:1520px;margin:auto;display:grid;grid-template-columns:190px minmax(0,1fr);border-radius:13px;background:#f4f7fa;box-shadow:0 22px 88px #0a203c40,0 0 0 100vmax #0c203453;overflow:hidden}.reopen{position:absolute;right:22px;bottom:26px;background:#113a48;color:#fff;border:1px solid #426471;font-weight:600;border-radius:10px;box-shadow:0 5px 22px #06203835;padding:12px 25px}button,input{font:inherit;color:inherit;border:1px solid #ccd7df;border-radius:6px;background:#fff;padding:7px 12px;min-width:0}button,summary,a{cursor:pointer}button{display:inline-flex;align-items:center;justify-content:center;gap:7px;font-weight:600;font-size:13px;white-space:nowrap}button:hover:not(:disabled){background:#eaf7f5;color:#075c56;border-color:#64acaa}button:disabled{opacity:.52;cursor:default}:focus-visible{outline:3px solid #4296d7;outline-offset:2px}svg{width:18px;height:18px;stroke:currentColor;stroke-width:1.6;fill:none;stroke-linejoin:round;stroke-linecap:round;flex:none}aside{display:flex;flex-direction:column;min-height:0;overflow:auto;gap:8px;background:#102c3a;color:#e6f2f5;padding:0 12px}.brand{display:flex;align-items:center;gap:9px;margin:0 7px;height:69px;border-bottom:1px solid #2e4753;font-size:21px}.brand svg{width:28px;height:28px;color:#5bddbd}.navtitle,.stamp{color:#9db7c3;font-size:11px;letter-spacing:1.15px;margin:20px 9px 6px;font-weight:600}nav{display:grid;gap:4px;overflow:auto}nav :focus-visible{outline-offset:-3px}button.page{justify-content:flex-start;border:0;background:none;color:#d9e7ed;padding:12px 10px;font-size:14px;gap:10px;font-weight:500}button.page[aria-current=page]{background:#1e5159;color:#fff;box-shadow:inset 3px 0 #64dfbd}button.page[aria-current=page] svg{color:#68e5c2}.credits{margin:auto 6px 15px;border-top:1px solid #36515e;padding-top:13px}.stamp{margin:0 0 7px;color:#e6f2f5;font-size:12px;letter-spacing:.4px}.credits a{color:inherit;text-decoration:none}.credits .fork{display:inline-flex;align-items:center;gap:5px;font-size:15px;color:#7ee3cd;font-weight:700}.fork span,.source{font-size:12px;color:#bdd1dc;font-weight:400}.source{margin-top:4px;white-space:nowrap}.credits svg{width:13px;height:13px}.credits a:hover{color:#fff;text-decoration:underline}.work{display:flex;flex-direction:column;min-height:0;min-width:0}.top,.context,.row,.cmd,.gridtools,.foot,.pair,.selector{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.top,.context,.foot,.spread,.cmd,.pair{justify-content:space-between}.top,.context{padding:12px 24px}.top{background:#fff;border-bottom:1px solid #dae3eb;flex-wrap:nowrap;min-height:69px}.identity{display:flex;gap:12px;align-items:baseline;flex:1;min-width:0;overflow:hidden}.version,.device{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.version{font-size:16px}.device,.muted,.hint,.foot,small{color:#516779;font-size:13px}.lock{font-size:12px;font-weight:600;color:#096252;background:#e4f5ef;border-radius:20px;padding:5px 11px}.square{width:32px;height:32px;font-size:20px;font-weight:400}.scope,.scope label{display:flex;align-items:center;gap:8px;font-size:13px;color:#476175;font-weight:600;min-width:0}.scope input{width:158px;color:#143146;font-weight:400}.refresh svg{width:14px;height:14px}.heading{padding:6px 24px 14px}h2,h3,p{margin:0}h2{font-size:24px;letter-spacing:-.5px;line-height:1.3}h3{font-size:15px;margin-bottom:12px}.heading p{margin-top:4px}.content{overflow:auto;flex:1;padding:2px 24px 18px;overscroll-behavior:contain}.parts,.pageview{display:grid;gap:14px;grid-template-columns:minmax(0,1fr)}section,.facts{background:#fff;border:1px solid #dce4eb;border-radius:10px;overflow:hidden}section{padding:16px 18px}.facts{display:flex;flex-wrap:wrap;padding:15px 0;gap:12px 0}section .facts{border:none;padding:4px 0}.facts>div{flex:1;min-width:130px;padding:2px 18px;border-left:1px solid #e1e8ed;overflow-wrap:anywhere}.facts>div:first-child{border:0}.facts strong{display:block;font-size:16px;margin-top:3px}.cmd{padding:11px 0;border-top:1px solid #e3e9ef}.inspect{color:#006559;background:#ecf7f4;border-color:#b6dcd2;padding:5px 16px}pre,code{font:13px/1.5 Consolas,monospace;overflow-wrap:anywhere}pre{margin:6px 0;padding:14px;max-height:42vh;overflow:auto;background:#102b38;color:#e3f5f3;border-radius:7px;white-space:pre-wrap}.result:not(:empty){padding:0 0 15px}details{padding:10px 0}summary,a{font-weight:600;color:#006b67}summary{margin:0 0 3px}.diagnostics{background:#fff;padding:10px 24px;border-top:1px solid #dce4eb;max-height:35%;overflow:auto;font-size:13px}.pair{padding:5px 0;border-top:1px solid #e2eaf0;overflow-wrap:anywhere}.gridtools{margin:5px 0 12px}.gridtools input{width:min(290px,100%)}.scroll{overflow:auto;max-height:55vh;border:1px solid #dce4eb;border-radius:7px}table{border-spacing:0;width:100%;font-size:13px;line-height:1.42}th,td{text-align:left;padding:10px 12px;vertical-align:top;border-bottom:1px solid #e5edf1}th{position:sticky;top:0;white-space:nowrap;z-index:1;color:#435c70;background:#edf3f7}td{max-width:450px;min-width:70px;white-space:pre-line;overflow-wrap:anywhere}tr:last-child td{border-bottom:none}tbody tr:hover{background:#f3fcfa}.header{background:transparent;border:0;padding:0;font-size:12px;text-transform:capitalize}.foot{margin-top:9px}.foot span{margin-right:auto}.badge{display:inline-block;font-size:12px;font-weight:600;border-radius:5px;padding:3px 7px;white-space:nowrap}.good{color:#075f42;background:#dff6eb}.bad{color:#9e3223;background:#ffebe6}.dim{background:#eef2f6;color:#395162}.picker,.selector{padding:12px;background:#f4f7fa;margin:10px 0;border-radius:8px}.checks{margin-top:12px;display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));max-height:180px;overflow:auto;gap:8px;font-size:13px;overflow-wrap:anywhere}.checks label{display:flex;gap:6px;align-items:center;cursor:pointer}input[type=checkbox]{accent-color:#007563}.notice,.empty{padding:10px 14px;border-radius:7px;font-size:13px;background:#eaf4fa;color:#214e67;overflow-wrap:anywhere}section .notice,.result p{margin-bottom:10px}.warn{background:#fff2d6;color:#774508}.error{background:#fff0ed;color:#972a1d}.ok{color:#006044;background:#d9f5e7}.banner:not(:empty){margin:0 24px 10px}dialog{border:1px solid #c3d2da;padding:22px;border-radius:12px;width:min(460px,92vw);max-height:85vh;box-shadow:0 15px 70px #0f29394d}dialog::backdrop{background:#0a213980}dialog p,dialog .notice{margin:12px 0}dialog input{width:100%}.confirmation{overflow-wrap:anywhere}.wide{width:min(780px,94vw)}.end{justify-content:flex-end;margin-top:16px}.drill{margin-top:16px}.selector>.row{margin-left:auto}.selector p{flex-basis:100%;margin:0;overflow-wrap:anywhere}.operate,.danger{color:#aa3526;border-color:#e8b8ae}button.danger{background:#a62e1d;color:#fff}@media(max-width:900px){.frame{inset:1vh 1vw;grid-template-columns:minmax(0,1fr);grid-template-rows:auto minmax(0,1fr)}aside{display:block;min-width:0;padding:6px 10px}nav{display:flex;overscroll-behavior:contain}button.page{flex:none}.credits{margin:5px 0 0;padding-top:4px;display:flex;justify-content:space-between;align-items:center;gap:0 8px;flex-wrap:wrap}.stamp{margin:0;letter-spacing:0}.credits .fork{font-size:12px;gap:3px}.stamp,.fork span,.source{font-size:11px;margin:0}.brand,.navtitle{display:none}.top,.context,.heading,.content,.diagnostics{padding-left:13px;padding-right:13px}.top{min-height:54px;padding-block:8px}.identity{display:grid;gap:0}.scope input{width:95px}section{padding:12px}.lock{display:none}.context{gap:6px;padding-block:8px}.scope,.scope label{gap:4px}h2{font-size:20px}.heading p{display:none}.scope button,.refresh{padding:6px 8px}button.page{padding:9px}.heading{padding-block:4px 10px}}@media(max-width:450px){.credits svg{display:none}.refresh svg{display:none}.scope input{width:70px}.scope label{font-size:11px}.facts strong{font-size:14px}}.shield{position:absolute;inset:0;pointer-events:auto}.hint{margin:0 0 10px}.work>.notice{margin:0 24px 12px}.content[inert]{opacity:.45}.stacked{min-width:100px;overflow-wrap:anywhere}.stacked small,.identity-facts strong{display:block;margin-top:4px}.stacked small{font-size:12px}.identity-facts{display:grid;gap:10px 18px;grid-template-columns:repeat(auto-fit,minmax(min(145px,100%),1fr));padding:12px 14px;margin:10px 0;border:1px solid #d7e4ec;border-radius:8px;overflow-wrap:anywhere}dialog h2{overflow-wrap:anywhere}"));
    const pages = [
      [
        "System info",
        system,
        "Device status and system settings",
        "M3 4h18v13H3zM8 21h8m-4-4v4M6 9h5M6 12h8"
      ],
      [
        "ARP info",
        arp,
        "Address resolution and neighbor states",
        "M9 3h6v6H9zM3 16h6v5H3zM15 16h6v5h-6zM12 9v4m-6 3v-3h12v3"
      ],
      [
        "Local-in policy",
        local,
        "Rules for traffic addressed to this FortiGate",
        "M12 2l9 4v5q-1 8-9 11Q4 19 3 11V6zM8 12l3 3 5-6"
      ],
      [
        "NTP info",
        ntp,
        "Clock, server reachability and synchronization",
        "M12 3a9 9 0 1 0 .1 0M12 7v5l4 2"
      ],
      [
        "Firewall policy",
        firewall,
        "Policy inventory and object references",
        "M3 4h18v16H3zM3 9h18M3 15h18M10 9V4m4 11V9m-4 11v-5"
      ],
      [
        "IPsec tunnels",
        vpn,
        "Gateways, selectors and traffic counters",
        "M9 14l6-6M6 10l-2 2a5 5 0 0 0 7 7l3-3M18 14l2-2a5 5 0 0 0-7-7l-3 3"
      ]
    ];
    function icon(path) {
      const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), s = document.createElementNS(ns, "path");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("aria-hidden", "true");
      s.setAttribute("d", path);
      svg.append(s);
      return svg;
    }
    let index = 0, ctx, disposed = false, records = /* @__PURE__ */ new Map();
    let vdomState = {};
    const vdom = field("VDOM", currentScope), device = el("span", "device", "Checking device\u2026"), vlabel = el("strong", "version", "FG-Magic");
    vdom.maxLength = 79;
    const diagBody = el("div", "diagbody");
    const diag = details("Connection checks", diagBody);
    diag.className = "diagnostics";
    const updateChecks = () => {
      diagBody.replaceChildren(
        ...[...records].map(([k, v]) => el("div", "pair", el("code", "", k), el("span", "", v)))
      );
    };
    const heading = el("h2"), desc = el("p", "muted"), banner = el("div", "banner"), main = el("div", "content");
    main.tabIndex = -1;
    const nav = el("nav");
    const buttons = pages.map(([name, , , path], i) => {
      const b = button(name, () => show(i), "page");
      b.prepend(icon(path));
      nav.append(b);
      return b;
    });
    const close = button("\xD7", () => destroy(), "square");
    close.title = "Close Tools";
    close.setAttribute("aria-label", "Close Tools");
    const minimize = button("\u2212", () => hide(), "square");
    minimize.title = "Minimize";
    minimize.setAttribute("aria-label", "Minimize");
    const reopen = button("Tools", () => open(), "reopen");
    reopen.hidden = true;
    const refresh = button("Refresh", () => show(index), "refresh");
    refresh.prepend(icon("M20 4v6h-6M4 20v-6h6M5 9a8 8 0 0 1 14-1l1 2M4 14l1 2a8 8 0 0 0 14-1"));
    const apply = button("Apply", setScope);
    const bar = el(
      "div",
      "top",
      el("div", "identity", vlabel, device),
      el("span", "lock", "Automatic diagnostics"),
      minimize,
      close
    );
    const actions2 = el("div", "scope", el("label", "", "REST VDOM ", vdom), apply);
    const pending = note("VDOM edit pending. Apply it or restore the previous name to use this view.");
    pending.hidden = true;
    const syncField = () => {
      main.inert = currentScope !== vdom.value;
      pending.hidden = !main.inert;
      apply.hidden = !main.inert;
    };
    function credit(label, url, cls = "") {
      const link = el("a", cls, label);
      link.href = url;
      link.title = link.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.referrerPolicy = "no-referrer";
      return link;
    }
    const fork = credit("yuvalg72", "https://github.com/yuvalg72/fgt-webui-tools", "fork");
    fork.prepend(el("span", "", "Fork by"));
    fork.append(icon("M14 4h6v6M20 4l-9 9M10 5H5v14h14v-5"));
    const left = el(
      "aside",
      "",
      el("div", "brand", icon("M12 2l9 4v6q-1 7-9 10Q4 19 3 12V6zM8 9h8M8 13h5"), el("b", "", "Tools")),
      el("div", "navtitle", "DIAGNOSTICS"),
      nav,
      el(
        "footer",
        "credits",
        el("div", "stamp", "FG-Magic / 0.3.5"),
        fork,
        el(
          "div",
          "source",
          "Original ",
          credit("fwsec", "https://github.com/fwsec/fgt-webui-tools"),
          " \xB7 ",
          credit("GPLv3", "https://github.com/fwsec/fgt-webui-tools/blob/main/LICENSE")
        )
      )
    );
    const page = el(
      "div",
      "work",
      bar,
      el("div", "context", actions2, refresh),
      el("div", "heading", heading, desc),
      pending,
      banner,
      main,
      diag
    );
    const frame = el("div", "frame", left, page);
    frame.setAttribute("role", "region");
    frame.setAttribute("aria-label", "FG-Magic Tools");
    const shield = el("div", "shield");
    root.append(shield, frame, reopen);
    const previous = document.activeElement;
    function hide() {
      if (ctx?.busy) return;
      if (root.querySelector("dialog[open]")) return;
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
      if (disposed || !force && ctx?.busy) return;
      disposed = true;
      ctx?.controller.abort();
      window.removeEventListener("pagehide", unload);
      host.remove();
      if (!force && previous?.isConnected) previous.focus({ preventScroll: true });
    }
    const unload = () => destroy(true);
    window.addEventListener("pagehide", unload, { once: true });
    host.addEventListener("fgm-open", open);
    root.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !root.querySelector("dialog[open]")) hide();
      e.stopPropagation();
    });
    vdom.onkeydown = (e) => {
      if (e.key === "Enter") setScope();
    };
    function setScope() {
      const v = vdom.value.trim();
      if (v && !scopeOK(v)) {
        vdom.setCustomValidity("Enter one VDOM name. Clear the field to use the session default.");
        vdom.reportValidity();
        return;
      }
      vdom.setCustomValidity("");
      currentScope = v;
      show(index);
    }
    vdom.oninput = () => {
      vdom.setCustomValidity("");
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
      root.querySelectorAll("dialog").forEach((d) => d.remove());
      index = i;
      vdom.value = currentScope;
      syncField();
      const controller = new AbortController(), signal = controller.signal;
      records = /* @__PURE__ */ new Map();
      const report = (key, value) => {
        if (!signal.aborted) {
          records.set(key, value);
          updateChecks();
        }
      };
      const scope = currentScope;
      const context = ctx = { controller, signal, scope, host: root, reportAction, setBusy };
      heading.textContent = pages[i][0];
      desc.textContent = pages[i][2];
      banner.replaceChildren();
      buttons.forEach((b, j) => b.setAttribute("aria-current", j === i ? "page" : "false"));
      report("Transport", location.protocol === "https:" ? "HTTPS" : "HTTP \xB7 operations and CLI locked");
      report("CLI", "No commands for this view");
      const slot = el("div", "pageview", el("p", "muted", "Reading device status\u2026"));
      main.replaceChildren(slot);
      main.scrollTop = 0;
      device.textContent = "Checking status\u2026";
      vlabel.textContent = "FG-Magic";
      const statusClient = client({ scope, signal, report, timeout: 6e3 });
      try {
        const status = verified ?? await statusClient.request(STATUS);
        if (verified) report(STATUS, "FortiGate verified");
        if (signal.aborted) return;
        if (!object(status.results)) throw Error("Unexpected system status format.");
        context.info = status;
        if (!scope && scopeOK(status.vdom)) {
          currentScope = context.scope = status.vdom;
          if (!vdom.value) vdom.value = status.vdom;
          syncField();
        }
        vlabel.textContent = String(status.results.hostname || "FortiGate");
        device.textContent = [status.version, status.build ? "build " + status.build : ""].filter(Boolean).join(" \xB7 ") || "Version unavailable";
        report(
          "Compatibility",
          supported(status.version) ? "Target release family \xB7 verify on device" : "Unrecognized release \xB7 viewing only"
        );
        if (!status.results.hostname) report("Prompt", "Host missing \xB7 detect from CLI");
        if (!supported(status.version))
          banner.replaceChildren(
            note("Unrecognized firmware. Operations are disabled. Verify results in the native GUI.")
          );
      } catch (e) {
        if (signal.aborted) return;
        context.error = e.message;
        device.textContent = "Status unavailable";
        if (i !== 0)
          banner.replaceChildren(note("System status unavailable. Viewing only. " + e.message));
      }
      if (signal.aborted) return;
      context.api = client({ scope: context.scope, signal, report });
      report("REST VDOM", context.scope || "Session default \xB7 not confirmed");
      const result = context.info?.results;
      const identity = context.info?.serial || result?.hostname;
      if (!identity || identity !== vdomState.identity) vdomState = { identity };
      vdomState.mode = vdomMode(
        result?.vdom_mode,
        result?.["vdom-mode"],
        result?.vdom_enabled,
        result?.virtual_domain
      ) ?? vdomState.mode;
      context.cli = new ConsoleQueue({
        vdom: vdomState,
        hostname: context.info?.results?.hostname || "",
        scope: context.scope,
        signal,
        state: (s) => report("CLI", s)
      });
      slot.replaceChildren();
      const body = el("div", "parts");
      slot.prepend(body);
      try {
        await pages[i][1](context, body);
      } catch (e) {
        body.append(note(e.message, "error"));
      }
    }
    document.body.append(host);
    open();
    show(0, initialStatus);
  }
  if (document.body) boot();
  else document.addEventListener("DOMContentLoaded", boot, { once: true });
})();
