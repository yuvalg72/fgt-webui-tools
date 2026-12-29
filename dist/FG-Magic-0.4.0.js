/* FG-Magic 0.4.0 | Fork by yuvalg72 | Based on fwsec/FortiGate WebUI Tools by Danny Jung and contributors | GNU GPLv3, no warranty | see LICENSE */
(() => {
  // src/api.js
  var STATUS = "monitor/system/status";
  var VPN = "monitor/vpn/ipsec";
  var object = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  var supported = (v) => /^v?7\.(2|4|6)\.\d+\b/.test(v);
  var scopeOK = (v) => typeof v === "string" && /^[\p{L}\p{N}_. -]{1,79}$/u.test(v) && v === v.trim() && v.toLowerCase() !== "global";
  function readCookie(raw, port = "") {
    let matches = raw.split(";").map((p) => p.trim()).filter((p) => /^ccsrf_?token[\w-]*=/.test(p));
    if (matches.length > 1) matches = matches.filter((p) => p.split("=")[0].split("_").includes(port));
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
          options.headers["X-Csrftoken"] = readCookie(document.cookie, location.port || "443");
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
        const message = controller.signal.aborted ? writing ? "No answer. The device may have applied this change." : "Request canceled or timed out." : e instanceof TypeError ? "Network error or login redirect." : e.message;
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
        for (const row of page) rows.push(row);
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

  // src/catalog.js
  var octet = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
  var kinds = {
    ip: ["IPv4 address", "".concat(octet, "(?:\\.").concat(octet, "){3}")],
    host: ["IPv4 address or host name", "[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}"],
    name: ["Interface or tunnel name", "[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,34}"],
    port: ["Destination port", "[1-9]\\d{0,4}"]
  };
  var catalog = {
    Performance: [
      ["CPU, memory and uptime", "!get system performance status"],
      ["Busiest processes", "!diagnose sys top 1 30 1", "One sample of 30 processes"],
      ["Conserve mode", "!diagnose hardware sysinfo conserve", "State and memory thresholds"],
      ["Memory breakdown", "!diagnose hardware sysinfo memory"],
      ["Crash log", "!diagnose debug crashlog read", "Process crashes and conserve events"],
      ["Temperature, fans and power", "!execute sensor list", "Hardware models only"],
      ["Firmware partitions", "!diagnose sys flash list"],
      ["Engine and signature versions", "!diagnose autoupdate versions"],
      ["FortiGuard servers", "!diagnose debug rating", "Round trip and lost requests"]
    ],
    Sessions: [
      ["Find sessions", "", "NAT, policy, traffic and SD-WAN rule for each match"],
      ["Session table statistics", "!diagnose sys session stat", "Clashes, drops and memory tension"],
      ["IP pool use", "diagnose firewall ippool-all stats"],
      ["Traffic shapers", "diagnose firewall shaper traffic-shaper list", "Current rate and drops"],
      ["Per-IP shapers", "diagnose firewall shaper per-ip-shaper list"],
      ["Resolved FQDN objects", "diagnose firewall fqdn list-all"]
    ],
    Routing: [
      ["Which route is used?", "get router info routing-table details {ip}"],
      ["All candidate routes", "get router info routing-table database", "Includes inactive routes"],
      ["Policy routes", "diagnose firewall proute list", "Includes routes made by SD-WAN and ISDB"],
      ["Kernel routes", "get router info kernel", "What the kernel forwards with"],
      ["BGP summary", "get router info bgp summary"],
      ["BGP neighbor detail", "get router info bgp neighbors {ip}"],
      ["BGP routes sent", "get router info bgp neighbors {ip} advertised-routes"],
      [
        "BGP routes received",
        "get router info bgp neighbors {ip} received-routes",
        "Needs soft-reconfiguration on the neighbor"
      ],
      ["OSPF neighbors", "get router info ospf neighbor"],
      ["OSPF interfaces", "get router info ospf interface"],
      ["OSPF database", "get router info ospf database brief"]
    ],
    "SD-WAN": [
      ["Link health", "diagnose sys sdwan health-check status", "Loss, latency, jitter and SLA map"],
      ["Members", "diagnose sys sdwan member"],
      ["Why a rule picks a link", "diagnose sys sdwan service4", "Member order for each rule"],
      ["SLA history", "diagnose sys sdwan intf-sla-log {name}"]
    ],
    VPN: [
      ["Tunnel summary", "get vpn ipsec tunnel summary", "Selectors, packets and errors"],
      ["IKE gateway", "diagnose vpn ike gateway list name {name}", "Keys are hidden"],
      ["Phase 2 SA and offload", "diagnose vpn tunnel list name {name}", "Keys are hidden"],
      ["Crypto engine use", "!diagnose vpn ipsec status", "Hardware or software for each cipher"]
    ],
    Interfaces: [
      ["Port errors and drops", "!diagnose hardware deviceinfo nic {name}"],
      ["Kernel interface state", "!diagnose netlink interface list {name}"],
      ["LACP partner state", "!diagnose netlink aggregate name {name}"],
      ["Optical levels", "!get system interface transceiver"],
      ["LLDP neighbors", "!diagnose lldprx neighbor summary"]
    ],
    HA: [
      ["Cluster status", "!get system ha status", "Includes why this unit is primary"],
      ["Compare checksums", "!diagnose sys ha checksum cluster"],
      ["Event history", "!diagnose sys ha history read"],
      ["Heartbeat and priority", "!diagnose sys ha dump-by vcluster"]
    ],
    Reachability: [
      ["Ping", "execute ping {host}", "Sends five packets from this FortiGate"],
      ["Traceroute", "execute traceroute {host}", "Sends probes. Can take 90 seconds"],
      ["DNS servers", "!diagnose test application dnsproxy 3", "Configured servers and latency"]
    ]
  };
  var listSessions = "diagnose sys session list";
  var showFilter = "diagnose sys session filter";
  var sessionSteps = ["clear", "src {ip}", "dst {ip}", "dport {port}"].map((s) => showFilter + " " + s);
  var templates = [
    ...Object.values(catalog).flat().map(([, command]) => command).filter(Boolean),
    ...sessionSteps,
    "diagnose sys sdwan service",
    showFilter,
    listSessions
  ].map((template) => {
    const wide = template[0] === "!";
    const command = wide ? template.slice(1) : template;
    const pattern = command.replace(/\{(\w+)\}/g, (_, kind) => kinds[kind][1]);
    return {
      pattern: RegExp("^" + pattern + "$"),
      scoped: !wide && /\{|session (?:list|filter)/.test(command)
    };
  });
  var findTool = (command) => templates.find((t) => t.pattern.test(command));
  var inputKind = (command) => /\{(\w+)\}/.exec(command)?.[1];
  var inputLabel = (kind) => kinds[kind][0];
  var validInput = (kind, value) => RegExp("^" + kinds[kind][1] + "$").test(value);
  function toolCommand(template, value, version) {
    const kind = inputKind(template);
    if (kind && !validInput(kind, value)) return "";
    const [, major, minor, patch] = /^v?(\d+)\.(\d+)\.(\d+)/.exec(version) || [];
    const command = template.replace(/^!/, "").replace(/\{\w+\}/, () => value);
    return major * 1e6 + minor * 1e3 + +patch < 7004004 ? command.replace(/service4$/, "service") : command;
  }
  function sessionCommands({ src, dst, port }) {
    if (!src && !dst) return [];
    const values = [
      ["src", "ip", src],
      ["dst", "ip", dst],
      ["dport", "port", port]
    ].filter((x) => x[2]);
    if (values.some(([, kind, value]) => !validInput(kind, value)) || port > 65535) return [];
    return [
      showFilter + " clear",
      ...values.map(([key, , value]) => "".concat(showFilter, " ").concat(key, " ").concat(value)),
      showFilter,
      listSessions
    ];
  }
  var filterActive = (body) => /^\s*(?:source|dest) ip\s*:\s*\d/im.test(body);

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
    if (findTool(cmd)?.scoped) return true;
    return named.some(
      (p, i) => cmd.startsWith(p + " ") && vpnCommand(i, cmd.slice(p.length + 1).replace(/^"|"$/g, "")) === cmd
    );
  }
  function clean(s) {
    return s.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "").replace(/\r\n?/g, "\n").replace(/[\x01-\x08\x0B-\x1F\x7F]/g, "");
  }
  var secretWord = /\b(?:psksecret\w*|presharedkey|pass(?:word|wd|phrase|code)\w*|private[-_ ]?key|secret|(?:auth|priv)-?(?:pwd|passwd|password)|community|token|api[-_]?key|(?:enc|auth)key|key|sk_[a-z]+|skeyid\w*)\b/i;
  var keyMaterial = /^(\s*(?:enc|dec|auth|ah|esp)\s*[:=]\s*[\w-]+)\s+\S.*$/i;
  var longHex = /\b(?:0x)?[\da-f]{32,}\b/gi;
  function redact(s) {
    let block = false;
    return s.split("\n").map((line2) => {
      const inside = block;
      if (/-----BEGIN [A-Z ]+-----/.test(line2)) block = true;
      if (/-----END [A-Z ]+-----/.test(line2)) block = false;
      if (inside || block || secretWord.test(line2) || /\bENC\s+\S+/.test(line2))
        return "[sensitive line hidden]";
      return line2.replace(keyMaterial, "$1  [key hidden]").replace(longHex, "[key hidden]");
    }).join("\n");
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
      if (!allowed.has(command) && !isNamed(command) && !findTool(command))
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
      this.filtered = false;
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
            this.filtered = false;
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
            return finish("CLI context does not confirm this VDOM. Scoped diagnostics stopped.");
          if (isNamed(cmd) && !this.hint)
            return finish("CLI prompt was not confirmed. Scoped diagnostics stopped.");
          if (cmd === listSessions && !this.filtered)
            return finish("The session filter was not confirmed. Sessions were not listed.");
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
          if (!prompt(clean(text.slice(-1024)), this.hostname)) return;
          const t = clean(text);
          const tail = prompt(t, this.hostname);
          if (!tail) return;
          if (tail.domain && this.hint?.domain && tail.domain !== this.hint.domain) return;
          this.hint = tail;
          if (!sent) {
            send();
            return;
          }
          let body = t.slice(0, tail.index).replace(/\0/g, "").trim();
          if (!body) return;
          if (body.startsWith(cmd)) body = body.slice(cmd.length).trim();
          if (!body) body = "Command completed without output.";
          if (cmd.startsWith(showFilter)) this.filtered = cmd === showFilter && filterActive(body);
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
          // Probes wait for each unanswered hop.
          cmd.startsWith("execute ") ? Math.max(this.timeout, 9e4) : this.timeout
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
  var pairs = (line2) => Object.fromEntries([...line2.matchAll(/([\w-]+)=(\S+)/g)].map((m) => [m[1], m[2]]));
  function parseSessions(body) {
    return body.split(/^(?=session info:)/m).filter((block) => block.startsWith("session info:")).map((block) => {
      const all = pairs(block), [, from, to, nat] = /dir=org \S+ (\S+?)->([^\s(]+)(?:\(([^)]*)\))?/.exec(block) || [], [, sent] = /org=(\d+)/.exec(block) || [], [, received] = /reply=(\d+)/.exec(block) || [];
      return {
        Protocol: { 1: "ICMP", 6: "TCP", 17: "UDP" }[all.proto] || all.proto,
        Source: from,
        Destination: to,
        "Translated to": /^0\.0\.0\.0:0$/.test(nat) ? "" : nat,
        Policy: all.policy_id,
        "SD-WAN rule": all.sdwan_service_id,
        "Bytes sent": sent,
        "Bytes received": received,
        "Age (s)": all.duration,
        "Expires (s)": all.expire
      };
    });
  }
  var tables = [
    [
      /^get router info bgp summary$/,
      /^(\d+(?:\.\d+){3})\s+\d\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s+(\S+)\s+(\S+)$/,
      ["Neighbor", "Remote AS", "Messages in", "Messages out", "Up / down for", "State / prefixes"]
    ],
    [
      /^diagnose sys top /,
      /^(\S+)\s+(\d+)\s+([A-Z](?:\s+[<N])?)\s+([\d.]+)\s+([\d.]+)(?:\s+(\d+))?$/,
      ["Process", "PID", "State", "CPU %", "Memory %", "Core"]
    ],
    [
      /^get vpn ipsec tunnel summary$/,
      /^'(.+)' (\S+)\s+selectors\(total,up\): (\d+)\/(\d+)\s+rx\(pkt,err\): (\d+)\/(\d+)\s+tx\(pkt,err\): (\d+)\/(\d+)$/,
      [
        "Tunnel",
        "Peer",
        "Selectors",
        "Selectors up",
        "Packets in",
        "Errors in",
        "Packets out",
        "Errors out"
      ]
    ]
  ];
  function parseOutput(cmd, body) {
    if (cmd === listSessions) return parseSessions(body);
    const table = tables.find(([name]) => name.test(cmd));
    const rows = [];
    let check;
    for (const raw of body.split("\n")) {
      const line2 = raw.trim();
      if (table) {
        const m = table[1].exec(line2);
        if (m) rows.push(Object.fromEntries(table[2].map((key, i) => [key, m[i + 1]])));
      } else if (cmd === "diagnose sys sdwan health-check status") {
        check = /^Health Check\((.+)\):/.exec(line2)?.[1] ?? check;
        const [, member] = /^Seq\((.+?)\): state\(/.exec(line2) || [];
        const value = Object.fromEntries(
          [...line2.matchAll(/([\w-]+)\(([^()]*)\)/g)].map((m) => [m[1], m[2]])
        );
        if (member)
          rows.push({
            "Health check": check,
            Member: member,
            State: value.state,
            Loss: value["packet-loss"],
            "Latency (ms)": value.latency,
            "Jitter (ms)": value.jitter,
            "SLA map": /sla_map=(\S+)/.exec(line2)?.[1]
          });
      } else if (commands.system.includes(cmd)) {
        const i = line2.indexOf(":");
        if (i > 0) rows.push({ Property: line2.slice(0, i).trim(), Value: line2.slice(i + 1).trim() });
      } else if (cmd === commands.arp[0]) {
        const m = /^(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(.+)$/.exec(line2);
        if (m) rows.push({ Address: m[1], "Age (min)": m[2], MAC: m[3], Interface: m[4] });
      } else if (cmd === commands.arp[1]) {
        const ip = line2.match(/\b\d+\.\d+\.\d+\.\d+\b/);
        if (ip) {
          const row = pairs(line2);
          rows.push({
            Address: ip[0],
            Interface: row.ifname || row.dev,
            MAC: line2.match(/(?:[\da-f]{2}:){5}[\da-f]{2}/i)?.[0],
            State: states[parseInt(row.state, 16)] || row.state,
            Use: row.use,
            Confirm: row.confirm,
            Update: row.update,
            Ref: row.ref
          });
        }
      } else if (cmd === commands.vpn[0]) {
        const m = /^([\w-]+):\s+(\d+)\s+(\d+)$/.exec(line2);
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
    const tone = /^(up|accept|enabled?|true|reachable|success|synchronized|alive|established|full)$/i.test(s) ? "good" : /^(down|deny|drop|failed|false|unreachable|error|dead|idle)$/i.test(s) ? "bad" : "dim";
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
    cellText = (r, k) => display(r[k]),
    reportText = cellText
  } = {}) {
    if (!rows.length) return el("p", "empty", "No records returned.");
    const keys = /* @__PURE__ */ new Set();
    rows.forEach((row) => Object.keys(row).forEach((k) => keys.add(k)));
    const defaults = columns || [...keys];
    const all = [.../* @__PURE__ */ new Set([...defaults, ...keys])];
    const secret = (k) => secretWord.test(k);
    const plainText = (row, k, read) => secret(k) ? "[hidden]" : read(row, k);
    const box = el("div", "grid"), tools2 = el("div", "gridtools"), body = el("div", "scroll"), foot = el("div", "foot");
    const input = field("Filter rows");
    input.type = "search";
    let active = [...defaults], offset = 0, sort = "", asc = true;
    const name = (k) => Object.hasOwn(labels, k) ? labels[k] : k;
    const collate = new Intl.Collator(void 0, { numeric: true, sensitivity: "base" });
    const visible = () => {
      const q = input.value.trim().toLowerCase();
      const filtered = q ? rows.filter((row) => active.some((k) => plainText(row, k, cellText).toLowerCase().includes(q))) : rows.slice();
      if (sort)
        filtered.sort(
          (a, b) => collate.compare(plainText(a, sort, cellText), plainText(b, sort, cellText)) * (asc ? 1 : -1)
        );
      return filtered;
    };
    box.table = () => ({
      columns: active.map(name),
      rows: visible().map((row) => active.map((k) => plainText(row, k, reportText)))
    });
    const draw = () => {
      const filtered = visible();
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
        const line2 = el("tr");
        for (const k of active) {
          const value = secret(k) ? "[hidden]" : Object.hasOwn(row, k) ? row[k] : void 0;
          const out = Object.hasOwn(render, k) ? render[k](value, row) : display(value);
          line2.append(el("td", "", out ?? "\u2014"));
        }
        for (const [, fn] of extra) line2.append(el("td", "", fn(row)));
        tbody.append(line2);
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
      tools2.append(input);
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
      tools2.append(
        button("Columns", () => {
          picker.hidden = !picker.hidden;
        })
      );
      box.append(tools2, picker);
    } else if (search) box.append(tools2);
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
  function commandList(ctx, list2, signal, fold = false) {
    const out = el("div", "commands");
    const commands2 = [...new Set(list2.filter(Boolean))];
    if (!commands2.length) {
      out.append(note("No eligible command. Check the configured object names."));
      return out;
    }
    const progress = el("p", "hint");
    progress.setAttribute("role", "status");
    out.append(progress);
    const steps = fold && details("Steps");
    const items = commands2.map((cmd, i) => {
      const status = el("span", "badge dim", "Queued");
      const body = el("div", "result");
      (steps && i < commands2.length - 1 ? steps : out).append(
        el("div", "cmd", el("code", "", cmd), status),
        body
      );
      return { cmd, status, body };
    });
    if (steps) out.append(steps);
    const canceled = () => ctx.signal.aborted || signal?.aborted;
    async function collect2() {
      let completed = 0;
      for (const [i, { cmd, status, body }] of items.entries()) {
        if (canceled()) return;
        progress.textContent = "Reading \xB7 " + (i + 1) + " of " + items.length;
        status.textContent = "Reading\u2026";
        try {
          const r = await ctx.cli.run(cmd, signal);
          if (canceled()) return;
          const ok = showResult(ctx, cmd, body, r);
          status.textContent = ok ? "Received" : "Rejected";
          status.className = ok ? "badge good" : "badge bad";
          if (ok) completed++;
          else if (steps) throw Error("A step was rejected. The search stopped.");
        } catch (e) {
          if (canceled()) {
            status.textContent = progress.textContent = "Stopped";
            return;
          }
          if (status.textContent !== "Rejected") status.textContent = "Unavailable";
          status.className = "badge bad";
          body.append(note(e.message, "error"));
          if (steps) steps.open = true;
          for (const item of items.slice(i + 1)) item.status.textContent = "Skipped";
          break;
        }
      }
      progress.textContent = completed + " of " + items.length + " received";
    }
    collect2();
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

  // src/tools.js
  var groups = Object.keys(catalog);
  function tools(ctx, panel) {
    const search = field("Find a tool or command"), tabs = el("div", "tabs"), list2 = el("div", "parts"), names = el("datalist");
    search.type = "search";
    names.id = "fgm-names";
    let group = groups[0];
    let running;
    function input(kind) {
      const f = field(inputLabel(kind));
      if (kind === "name") f.setAttribute("list", names.id);
      return f;
    }
    function check(f, ok, message) {
      f.setCustomValidity(ok ? "" : message);
      if (!ok) f.reportValidity();
      return ok;
    }
    function tool([title, command, about]) {
      const kind = inputKind(command), out = el("div"), fields = command ? kind ? [input(kind)] : [] : ["Source IPv4", "Destination IPv4", "Port"].map((x) => field(x));
      const run = () => {
        const values = fields.map((f) => f.value.trim());
        fields.forEach((f) => f.setCustomValidity(""));
        let commands2;
        if (command) {
          if (kind && !check(fields[0], validInput(kind, values[0]), "Enter one " + inputLabel(kind) + "."))
            return;
          commands2 = [toolCommand(command, values[0], ctx.info?.version)];
        } else {
          const [src, dst, port] = values;
          commands2 = sessionCommands({ src, dst, port });
          if (!check(fields[0], commands2.length, "Enter a valid source or destination address.")) return;
        }
        running?.abort();
        running = new AbortController();
        out.replaceChildren(commandList(ctx, commands2, running.signal, !command));
      };
      for (const f of fields) {
        f.oninput = () => fields.forEach((x) => x.setCustomValidity(""));
        f.onkeydown = (e) => {
          if (e.key === "Enter") run();
        };
      }
      return el(
        "section",
        "tool",
        el(
          "div",
          "toolhead",
          el("div", "", el("h3", "", title), about && el("p", "muted", about)),
          el("div", "gridtools", fields, button("Run", run))
        ),
        el(
          "code",
          "",
          command ? toolCommand(command, "\u2026", ctx.info?.version) || command.replace(/^!/, "") : "diagnose sys session list"
        ),
        out
      );
    }
    function draw() {
      const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
      const found = words.length ? Object.entries(catalog).flatMap(
        ([name, items]) => items.filter((item) => {
          const text = [name, ...item].join(" ").toLowerCase();
          return words.every((w) => text.includes(w));
        })
      ) : catalog[group];
      [...tabs.children].forEach(
        (b, i) => b.setAttribute("aria-pressed", !words.length && groups[i] === group)
      );
      running?.abort();
      list2.replaceChildren(...found.map(tool));
      if (!found.length) list2.append(el("p", "empty", "No matching tool."));
    }
    tabs.append(
      ...groups.map(
        (name) => button(name, () => {
          group = name;
          search.value = "";
          draw();
        })
      )
    );
    search.oninput = draw;
    panel.append(search, tabs, names, list2);
    draw();
    return ctx.api?.request("cmdb/system/interface", { format: "name" }).then((d) => names.append(...d.results.map((x) => Object.assign(el("option"), { value: x.name })))).catch(() => {
    });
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
  function assess(r, id2) {
    if (id2.aggregate) return [];
    const phase1 = count(r.connection_count);
    if (phase1 === "Unknown" || !Array.isArray(r.proxyid))
      return [["Undetermined. The inventory did not report both phases.", "warn"]];
    if (phase1 === "Down")
      return [
        [
          "Phase 1 is not connected. Check that the peer is reachable, then compare IKE version, proposals and authentication on both sides.",
          "error"
        ]
      ];
    const selectors = list(r.proxyid);
    const down = selectors.filter((p) => p.status === "down");
    const found = [];
    if (!selectors.length) found.push(["Phase 1 is connected but no selector was reported.", "warn"]);
    else if (down.length === selectors.length)
      found.push([
        "Phase 1 is connected but every selector is down. Compare selectors, Phase 2 proposals and PFS with the peer.",
        "error"
      ]);
    else if (down.length)
      found.push([
        "Some selectors are down \xB7 " + down.map((p) => display(p.p2name)).join(", ") + ". Compare them with the peer.",
        "warn"
      ]);
    if (down.length === selectors.length || r.incoming_bytes == null || r.outgoing_bytes == null)
      return found;
    const inbound = Number(r.incoming_bytes), outbound = Number(r.outgoing_bytes);
    if (outbound > 0 && inbound === 0)
      found.push([
        "Traffic is sent but none has returned. Check the remote route and policy, and whether ESP or UDP 4500 is filtered.",
        "warn"
      ]);
    else if (inbound > 0 && outbound === 0)
      found.push([
        "Traffic arrives but none is sent. Check the local route and policy toward the peer.",
        "warn"
      ]);
    else if (inbound === 0 && outbound === 0)
      found.push([
        "Connected with no traffic counted. Check the local route and policy, or send a test packet.",
        "warn"
      ]);
    return found.length ? found : [["Both phases are up and traffic was counted in both directions.", "ok"]];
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
      try {
        await send("down");
      } catch (e) {
        throw Error(e.message + " No Up request was sent. The selector may be down.");
      }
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
      assess(r, id2).map(([text, tone]) => note(text, tone)),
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
          // Comma-separated parts keep each state readable after its name becomes an alias.
          reportText: (r, k) => {
            const id2 = records.get(r);
            const join = (parts2) => [...new Set(parts2.filter(Boolean))].join(", ") || "\u2014";
            if (id2.aggregate && ["connection_count", "proxyid"].includes(k)) return "Profile only";
            if (k === "name") return join([id2.profile, id2.name]);
            if (k === "username") return join([id2.member, id2.endpoint]);
            if (k === "proxyid") return join([phase2(r.proxyid), selectorNames(r)]);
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

  // src/report.js
  var plain = /^(?:—|-?\d+(?:,\d{3})*(?:\.\d+)? ?(?:%|ms|[KMGT]?B)?|(?:en|dis)abled?|up|down|unknown|alive|dead|error|accept|deny|drop|ipsec|true|false|yes|no|all|any|none|always|root|(?:un)?reachable|received|rejected|static|connected?|local|bgp|ospf6?|rip|isis|kernel|established|idle|active|full|profile only|no selectors|\d+ up · \d+ down(?: · \d+ unknown)?|(?:all|dns|https?|ping|ssh|ntp|snmp)(?:_\w+)?)$/i;
  var structural = new Set(
    "action status state nat log group version proto protocol type fortios build interval sync metric distance priority age uptime device-time-utc server-mode reachable".split(
      " "
    )
  );
  var mask = /^(?:0\.0\.0\.0|(?:255\.){1,3}\d+(?:\.0)*)$/;
  var private4 = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|127\.)/;
  var isIPv6 = (s) => {
    if (s === "::" || (s.match(/:/g) || []).length < 2) return false;
    try {
      return !!new URL("http://[" + s + "]/");
    } catch {
      return false;
    }
  };
  function sanitizer(identifiers = []) {
    const aliases = /* @__PURE__ */ new Map(), counts = {};
    let names;
    const alias = (kind, value) => {
      const key = value.toLowerCase();
      if (!aliases.has(key)) {
        counts[kind] = (counts[kind] || 0) + 1;
        aliases.set(key, kind + "-" + counts[kind]);
        names = null;
      }
      return aliases.get(key);
    };
    for (const [kind, value] of identifiers) if (value) alias(kind, String(value));
    function text(value) {
      let s = String(value);
      names ??= [...aliases.keys()].filter((k) => k.length > 1).sort((a, b) => b.length - a.length).map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
      if (names)
        s = s.replace(
          new RegExp("(?<![\\w.-])(?:" + names + ")(?![\\w-])", "gi"),
          (x) => aliases.get(x.toLowerCase())
        );
      return s.replace(/[\w.+-]+@[\w.-]+/g, (x) => alias("account", x)).replace(/\b(?:[\da-f]{2}[:-]){5}[\da-f]{2}\b/gi, (x) => alias("mac", x)).replace(/\bF[A-Z0-9]{15}\b/g, (x) => alias("serial", x)).replace(
        /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g,
        (x) => mask.test(x) ? x : alias(private4.test(x) ? "private-ip" : "public-ip", x)
      ).replace(/(?<![\w:.])[\da-f:.]*:[\da-f:.]*(?![\w:])/gi, (x) => isIPv6(x) ? alias("ipv6", x) : x).replace(/\b(?:[a-z\d](?:[a-z\d-]*[a-z\d])?\.)+[a-z]{2,}\b/gi, (x) => alias("host", x));
    }
    function cell(column, value) {
      const s = String(value).trim();
      const kind = column.toLowerCase().replace(/[^a-z\d]+/g, "-");
      if (kind === "remote-as" && s !== "\u2014") return alias(kind, s);
      if (plain.test(s)) return s;
      if (structural.has(kind)) return text(s);
      return s.split(", ").map((part) => {
        if (plain.test(part)) return part;
        const seen = text(part);
        return seen !== part && /^[a-z\d-]+-\d+(?:[/:]\d+)?$/.test(seen) ? seen : alias(kind, part);
      }).join(", ");
    }
    return { text, cell };
  }
  var line = (cells) => "| " + cells.map((c) => c.replace(/\|/g, "\\|").replace(/\n/g, " ")).join(" | ") + " |";
  function compose({ title, version, firmware, identifiers = [], checks, sections }, includeCLI) {
    const safe = sanitizer(identifiers);
    const out = [
      "# FG-Magic report \xB7 " + title,
      "",
      "- FG-Magic " + version,
      "- FortiOS " + (firmware || "unavailable"),
      "- Created " + (/* @__PURE__ */ new Date()).toISOString(),
      "- Names and addresses are replaced with aliases. Review before sharing."
    ];
    const tables2 = sections.map(
      ({ tables: tables3 }) => tables3.flatMap(({ columns, rows }) => [
        "",
        line(columns),
        line(columns.map(() => "---")),
        ...rows.map((row) => line(row.map((v, i) => safe.cell(columns[i], v))))
      ])
    );
    sections.forEach(({ title: title2, notes, commands: commands2 }, i) => {
      out.push("", "## " + title2, ...notes.map((n) => "\n> " + safe.text(n)), ...tables2[i]);
      for (const { name, status, output } of commands2) {
        out.push("", "`" + safe.text(name) + "` \xB7 " + status);
        if (output && includeCLI)
          out.push("", "```text", safe.text(output).replace(/`{3,}/g, "'''"), "```");
      }
    });
    out.push("", "## Connection checks", "", ...checks.map(([k, v]) => "- " + k + " \xB7 " + safe.text(v)));
    return out.join("\n") + "\n";
  }
  function collect(main) {
    const text = (n) => n.textContent.trim();
    const blocks = [...main.querySelectorAll(".parts > .facts, .parts > .notice, section")].filter(
      (block) => !block.matches(".tool") || block.querySelector(".cmd")
    );
    return blocks.map((block) => {
      const own = (selector) => [block, ...block.querySelectorAll(selector)].filter(
        (n) => n.matches(selector) && !n.closest(".result")
      );
      const items = own(".facts").map((f) => ({
        columns: ["Property", "Value"],
        facts: [...f.children].map((c) => [text(c.children[0]), text(c.children[1])])
      }));
      return {
        title: block.querySelector("h3")?.textContent || "Summary",
        notes: own(".notice").map(text),
        tables: [
          ...items.map(({ facts: facts2 }) => ({
            columns: facts2.map((f) => f[0]),
            rows: [facts2.map((f) => f[1])]
          })),
          ...own(".grid").filter((g) => g.table).map((g) => g.table())
        ],
        commands: own(".cmd").map((c) => ({
          name: text(c.querySelector("code")),
          status: text(c.querySelector(".badge")),
          output: c.nextElementSibling?.querySelector("pre")?.textContent || ""
        }))
      };
    });
  }
  function openReport(root, main, meta) {
    const sections = collect(main);
    const cli = el("input");
    cli.type = "checkbox";
    const preview = el("textarea");
    preview.readOnly = true;
    preview.setAttribute("aria-label", "Report preview");
    const draw = () => {
      preview.value = compose({ ...meta, sections }, cli.checked);
    };
    cli.onchange = draw;
    const save = button("Save file", () => {
      const link = el("a");
      link.href = URL.createObjectURL(new Blob([preview.value], { type: "text/markdown" }));
      link.download = "fg-magic-report.md";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1e3);
    });
    const dialog = el(
      "dialog",
      "wide report",
      el(
        "div",
        "row spread",
        el("h2", "", "Report \xB7 " + meta.title),
        button("Close", () => dialog.close())
      ),
      note(
        "Known names, addresses, serials and accounts are replaced. Free text can still identify a device. Read the preview before sharing."
      ),
      preview,
      el("div", "row spread", el("label", "", cli, " Include CLI output"), save)
    );
    dialog.addEventListener("close", () => dialog.remove(), { once: true });
    draw();
    root.append(dialog);
    dialog.showModal();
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
    let status, theme;
    try {
      status = await client({ scope, signal: controller.signal, timeout: 6e3 }).request(STATUS);
      theme = await unpack();
    } catch {
      return;
    } finally {
      window.removeEventListener("pagehide", cancel);
      delete document[pending];
    }
    if (controller.signal.aborted || !fortiGateStatus(status) || !guiCandidate() || new URL(location.href).searchParams.get("vdom") !== requested || document.getElementById(id))
      return;
    mount(scope, status, theme);
  }
  async function unpack() {
    try {
      const bytes2 = Uint8Array.from(atob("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"), (c) => c.charCodeAt(0));
      const stream = new Blob([bytes2]).stream().pipeThrough(new DecompressionStream("deflate"));
      return await new Response(stream).text();
    } catch {
      return "";
    }
  }
  function mount(currentScope, initialStatus, theme) {
    const host = document.createElement("div");
    host.id = id;
    const root = host.attachShadow({ mode: "open" });
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(theme);
      root.adoptedStyleSheets = [sheet];
    } catch {
      root.append(el("style", "", theme));
    }
    const pages = [
      [
        "System info",
        system,
        "Device status and system settings",
        "M3 4h18v13H3zM8 21h8m-4-4v4M6 9h5M6 12h8"
      ],
      [
        "CLI tools",
        tools,
        "Read-only answers that otherwise need typed commands",
        "M3 4h18v16H3zM7 9l3 3-3 3M13 15h4"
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
    const report = button("Report", saveReport, "refresh");
    report.title = "Preview a sanitized copy of this view";
    report.prepend(icon("M6 3h9l4 4v14H6zM14 3v5h5M9 13h7M9 17h7"));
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
        el("div", "stamp", "FG-Magic / 0.4.0"),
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
      el("div", "context", actions2, el("div", "row", report, refresh)),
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
      window.removeEventListener("beforeunload", warn);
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
    const warn = (e) => e.preventDefault();
    function setBusy(busy) {
      window[busy ? "addEventListener" : "removeEventListener"]("beforeunload", warn);
      for (const n of [...buttons, close, minimize, vdom, apply, refresh, report]) n.disabled = busy;
    }
    function saveReport() {
      if (disposed || ctx?.busy || root.querySelector("dialog[open]")) return;
      openReport(root, main, {
        title: pages[index][0],
        version: "0.4.0",
        firmware: [ctx.info?.version, ctx.info?.build && "build " + ctx.info.build].filter(Boolean).join(" "),
        identifiers: [
          ["device", ctx.info?.results?.hostname],
          ["vdom", ctx.scope === "root" ? "" : ctx.scope]
        ],
        checks: [...records]
      });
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
      const track = (key, value) => {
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
      track("Transport", location.protocol === "https:" ? "HTTPS" : "HTTP \xB7 operations and CLI locked");
      track("CLI", "No commands for this view");
      const slot = el("div", "pageview", el("p", "muted", "Reading device status\u2026"));
      main.replaceChildren(slot);
      main.scrollTop = 0;
      device.textContent = "Checking status\u2026";
      vlabel.textContent = "FG-Magic";
      const statusClient = client({ scope, signal, report: track, timeout: 6e3 });
      try {
        const status = verified ?? await statusClient.request(STATUS);
        if (verified) track(STATUS, "FortiGate verified");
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
        track(
          "Compatibility",
          supported(status.version) ? "Target release family \xB7 verify on device" : "Unrecognized release \xB7 viewing only"
        );
        if (!status.results.hostname) track("Prompt", "Host missing \xB7 detect from CLI");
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
      context.api = client({ scope: context.scope, signal, report: track });
      track("REST VDOM", context.scope || "Session default \xB7 not confirmed");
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
        state: (s) => track("CLI", s)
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
