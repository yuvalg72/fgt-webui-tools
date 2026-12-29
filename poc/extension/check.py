"""Measure how the unchanged FG-Magic core behaves as an extension and as a bookmarklet.

Uses a synthetic page on 127.0.0.1 with a self-signed certificate. No appliance is contacted.
Run `node poc/extension/build.mjs` first. Requires a Chromium that offers Extensions.triggerAction.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

here = Path(__file__).resolve().parent
extension = here / 'unpacked'
core = (extension / 'core.js').read_text(encoding='utf-8')
panel = '#fg-magic-tools-v030'
chromium = os.getenv('CHROMIUM_PATH') or shutil.which('chromium')
results = []


def record(name, value, expected):
    results.append((name, value))
    print('PASS' if value == expected else 'FAIL', name, '·', value, flush=True)
    assert value == expected, (name, value, expected)


def click(context, page):
    """Trigger the toolbar action as a user would. It is what grants activeTab."""
    browser = context.browser.new_browser_cdp_session()
    page.bring_to_front()
    tabs = browser.send('Target.getTargets', {'filter': [{'type': 'tab'}]})['targetInfos']
    tab = next(t for t in tabs if t['url'] == page.url)
    extension_id = context.service_workers[0].url.split('/')[2]
    browser.send('Extensions.triggerAction', {'id': extension_id, 'targetId': tab['targetId']})
    browser.detach()


def run(context, base):
    def traffic():
        return json.loads(context.request.get(base + '/lab/log').text())

    def opened(path):
        page = context.new_page()
        page.set_default_timeout(5000)
        page.goto(base + path)
        return page

    def outcome(page):
        page.wait_for_timeout(1500)
        if not page.locator(panel).count():
            return 'no panel'
        return 'panel · ' + str(page.locator('.content .cmd .good').count()) + ' CLI reads'

    worker = context.service_workers[0]
    page = opened('/ng/system')
    refused = worker.evaluate("""async () => {
        for (const tab of await chrome.tabs.query({})) {
            try { await chrome.scripting.executeScript({target:{tabId:tab.id},func:()=>1}); return 'allowed'; }
            catch (e) {}
        }
        return 'refused';
    }""")
    record('Injection without a click', refused, 'refused')
    record('Traffic before a click', len(traffic()), 0)

    other = opened('/article')
    click(context, other)
    record('Click on an unrelated page', outcome(other), 'no panel')
    record('Traffic from an unrelated page', len(traffic()), 0)
    other.close()

    click(context, page)
    expect(page.locator('.version')).to_have_text('LAB')
    expect(page.locator('.content .cmd .good')).to_have_count(3)
    entries = traffic()
    rest = [e for e in entries if e['kind'] == 'rest']
    sockets = [e for e in entries if e['kind'] == 'socket']
    record('Session cookie on REST and socket', all(e['cookie'] for e in rest + sockets), True)
    record('REST fetch site', rest[0]['site'], 'same-origin')
    record('Socket origin matches the page', sockets[0]['origin'] == base, True)
    record('CLI commands', [e['path'] for e in entries if e['kind'] == 'command'],
           ['get system status', 'get system global', 'get system settings'])
    record('Page hooks that saw the extension', page.evaluate('seen'), [])
    record('Page script can read the open panel',
           page.evaluate("s=>document.querySelector(s).shadowRoot?.textContent.includes('synthetic lab')", panel), True)
    click(context, page)
    page.wait_for_timeout(300)
    record('Panels after a second click', page.locator(panel).count(), 1)
    page.close()

    marked = opened('/ng/system')
    marked.evaluate(core)
    expect(marked.locator('.content .cmd .good')).to_have_count(3)
    record('Page hooks that saw the bookmarklet', sorted(set(marked.evaluate('seen'))),
           ['fetch /api/v2/monitor/system/status', 'shadow open', 'socket'])
    marked.close()

    # A page policy that forbids connections separates the two execution worlds.
    sealed = opened('/ng/system?csp=sealed')
    click(context, sealed)
    record('Extension under connect-src none', outcome(sealed), 'panel · 3 CLI reads')
    sealed.close()
    sealed = opened('/ng/system?csp=sealed')
    sealed.evaluate(core)
    record('Bookmarklet under connect-src none', outcome(sealed), 'no panel')
    sealed.close()


def main():
    lab = subprocess.Popen(['node', str(here / 'appliance.mjs')], stdout=subprocess.PIPE, text=True)
    try:
        address = urlsplit(lab.stdout.readline().strip())
        options = {'executable_path': chromium} if chromium else {'channel': 'chromium'}
        with sync_playwright() as api:
            context = api.chromium.launch_persistent_context(
                '', headless=True, ignore_https_errors=True, **options,
                args=['--enable-unsafe-extension-debugging',
                      f'--disable-extensions-except={extension}', f'--load-extension={extension}'])
            if not context.service_workers:
                context.wait_for_event('serviceworker')
            print('Chromium', context.browser.version, flush=True)
            run(context, f'{address.scheme}://{address.netloc}')
            context.close()
    finally:
        lab.kill()
    print(len(results), 'observations recorded')


if __name__ == '__main__':
    main()
