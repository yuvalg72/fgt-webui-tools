import { object } from './api.js';

// Inspect only the current page and traffic the GUI has already initiated.
// Route, title and Angular elements alone are not sufficient evidence.
export function guiCandidate() {
  const { protocol, origin, pathname } = location;
  if (
    !/^https?:$/.test(protocol) ||
    /^\/(?:ng\/)?(?:login(?:check|\.html?)?|logout|remote|sslvpn|api)(?:\/|$)/i.test(pathname) ||
    document.querySelector('form[action*="logincheck"]')
  )
    return false;

  const prefix = origin + '/api/v2/';
  if (
    performance
      .getEntriesByType('resource')
      .some(
        ({ name, initiatorType }) =>
          (initiatorType === 'fetch' || initiatorType === 'xmlhttprequest') &&
          name.startsWith(prefix) &&
          /^(?:monitor\/system\/(?:status|resource|available-interfaces|firmware)|cmdb\/system\/(?:global|interface))(?:[/?]|$)/.test(
            name.slice(prefix.length),
          ),
      )
  )
    return true;

  const menu = document.querySelector('nu-nav-entry');
  if (menu && document.getElementById('ng1-app')) return true;
  const branded = /\bFortiGate\b/i.test(document.title);
  if (!branded && !menu) return false;
  if (
    branded &&
    (menu || /^\/ng\//.test(pathname) || document.querySelector('f-icon, .ftnt-device-fortinet'))
  )
    return true;
  return [...document.scripts].some(
    (s) =>
      s.src.startsWith(origin + '/') &&
      /^\/(?:[a-f0-9]{32}|static)\/runtime\.js(?:[?#]|$)/i.test(s.src.slice(origin.length)),
  );
}

export function fortiGateStatus(data) {
  if (
    data?.status !== 'success' ||
    !object(data.results) ||
    typeof data.version !== 'string' ||
    !/^v?\d+\.\d+\.\d+\b/.test(data.version)
  )
    return false;
  const r = data.results;
  const model = r.model_name || r.model || r.platform || '';
  const serial = data.serial || r.serial;
  if (typeof model !== 'string') return false;
  if (/^FortiGate(?:\b|VM|\d)/i.test(model)) return true;
  return !/^Forti/i.test(model) && typeof serial === 'string' && /^FG[A-Z0-9]{8,}$/i.test(serial);
}
