export const STATUS = 'monitor/system/status',
  VPN = 'monitor/vpn/ipsec';
export const object = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
export const supported = (v) => /^v?7\.(2|4|6)\.\d+\b/.test(v);
export const scopeOK = (v) =>
  typeof v === 'string' &&
  /^[\p{L}\p{N}_. -]{1,79}$/u.test(v) &&
  v === v.trim() &&
  v.toLowerCase() !== 'global';
// Older builds name the cookie ccsrftoken. FortiOS 7.6.3 is reported to use ccsrf_token_<port>_<hash>.
export function readCookie(raw, port = '') {
  let matches = raw
    .split(';')
    .map((p) => p.trim())
    .filter((p) => /^ccsrf_?token[\w-]*=/.test(p));
  // Cookies ignore ports, so two appliances behind one name can both leave a token here.
  if (matches.length > 1) matches = matches.filter((p) => p.split('=')[0].split('_').includes(port));
  if (matches.length !== 1) throw Error('CSRF cookie unavailable or ambiguous. Operation stopped.');
  let t = matches[0].slice(matches[0].indexOf('=') + 1);
  try {
    t = decodeURIComponent(t);
    if (t.startsWith('"')) t = JSON.parse(t);
  } catch {
    throw Error('Invalid CSRF cookie. Operation stopped.');
  }
  if (typeof t !== 'string' || !/^[\x21-\x7E]{1,1024}$/.test(t) || /[";,]/.test(t))
    throw Error('Invalid CSRF cookie.');
  return t;
}

export function client({ scope = '', signal, timeout = 12000, report = () => {} } = {}) {
  if (scope && !scopeOK(scope)) throw Error('Invalid VDOM. Enter one domain name.');
  async function request(path, params = {}, payload) {
    const writing = payload !== undefined;
    if (!/^(monitor|cmdb)\/[\w/-]+$/.test(path)) throw Error('Invalid endpoint');
    if (
      writing &&
      (!scope ||
        location.protocol !== 'https:' ||
        !/^monitor\/vpn\/(ipsec\/tunnel_(up|down|reset_stats)|ike\/clear)$/.test(path))
    )
      throw Error('Operation blocked by scope or transport checks.');
    const u = new URL('/api/v2/' + path, location.origin);
    for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
    if (scope) u.searchParams.set('vdom', scope);
    const controller = new AbortController();
    const abort = () => controller.abort();
    if (signal?.aborted) throw Error('View closed');
    signal?.addEventListener('abort', abort, { once: true });
    const timer = setTimeout(abort, timeout);
    let phase = 'Connecting';
    try {
      const options = {
        mode: 'same-origin',
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
        signal: controller.signal,
        headers: { Accept: 'application/json' },
      };
      if (writing) {
        options.method = 'POST';
        options.headers['Content-Type'] = 'application/json;charset=UTF-8';
        options.headers['X-Csrftoken'] = readCookie(document.cookie, location.port || '443');
        options.body = JSON.stringify(payload);
      }
      const r = await fetch(u, options);
      phase = 'HTTP ' + r.status;
      if (!r.ok)
        throw Error(phase + ([401, 403].includes(r.status) ? ' · Check session and permissions.' : ''));
      let data;
      try {
        data = await r.json();
      } catch {
        throw Error(phase + ' · Invalid JSON. Check the session.');
      }
      if (!object(data)) throw Error('Expected a single API response.');
      if (
        (data.status != null && data.status !== 'success') ||
        Number(data.http_status) >= 400 ||
        Number(data.error) < 0
      )
        throw Error(
          'API rejected the request' +
            (Number.isInteger(data.error) ? ' (' + data.error + ')' : '') +
            '.',
        );
      if (scope && data.vdom != null && scope !== data.vdom)
        throw Error('Response VDOM mismatch. Data withheld.');
      if (!writing && data.results == null) throw Error('No results field in response.');
      if (writing && data.status !== 'success') throw Error('No success acknowledgement.');
      report(path, phase);
      return data;
    } catch (e) {
      const message = controller.signal.aborted
        ? writing
          ? 'No answer. The device may have applied this change.'
          : 'Request canceled or timed out.'
        : e instanceof TypeError
          ? 'Network error or login redirect.'
          : e.message;
      report(path, message);
      throw Error(path + ' · ' + message);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
    }
  }
  async function list(path, params = {}, paged = path.startsWith('cmdb/')) {
    const rows = [],
      notes = [],
      seen = new Set();
    let scopeVerified = !!scope,
      start = 0,
      revision,
      version;
    for (let i = 0; i < 50; i++) {
      let d;
      try {
        d = await request(path, paged ? { ...params, start, count: 500 } : params);
      } catch (e) {
        if (!i || e.message.includes('mismatch')) throw e;
        notes.push(e.message);
        break;
      }
      if (!Array.isArray(d.results) || !d.results.every(object)) {
        if (!i) throw Error(path + ' · Expected a list of records.');
        notes.push('Unexpected page format.');
        break;
      }
      if (i && revision && d.revision && d.revision !== revision) {
        notes.push('Configuration changed while reading. Refresh.');
        break;
      }
      if (i === 0) {
        revision = d.revision;
        version = d.version;
      }
      scopeVerified = scopeVerified && d.vdom === scope;
      if (i && d.version && version && version !== d.version)
        throw Error('Firmware changed during read.');
      const page = d.results;
      if (paged) {
        const identity = JSON.stringify(page.map((r) => r.policyid ?? r['q_origin_key'] ?? r));
        if (seen.has(identity)) {
          notes.push('Server repeated a page.');
          break;
        }
        seen.add(identity);
      }
      for (const row of page) rows.push(row);
      const total = Number(d.matched_count ?? d.total ?? d.total_count);
      const next = Number(d.next_idx);
      const more =
        [true, 1, 'true', '1'].includes(d.limit_reached) ||
        total > rows.length ||
        (paged && d.limit_reached == null && !Number.isFinite(total) && page.length === 500);
      if (!more) break;
      if (!paged || !page.length || i === 49) {
        notes.push('More records may exist.');
        break;
      }
      if (Number.isFinite(next) && next > start) start = next;
      else start += page.length;
    }
    return { rows, notes, scopeVerified, version };
  }
  return { request, list, scope, signal };
}
