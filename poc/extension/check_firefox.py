"""Launch FG-Magic in Firefox from a real saved bookmark and from the experimental extension.

Set FIREFOX_PATH and GECKODRIVER_PATH. Install selenium separately. It is not a project dependency.
Uses the synthetic page in appliance.mjs. No appliance is contacted.
"""
import json
import os
import ssl
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

from selenium import webdriver
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.service import Service

here = Path(__file__).resolve().parent
root = here.parents[1]
version = json.loads((root / 'package.json').read_text())['version']
bookmark = (root / f'dist/FG-Magic-{version}.txt').read_text()

SAVE = """const [url, done] = arguments;
const {PlacesUtils} = ChromeUtils.importESModule('resource://gre/modules/PlacesUtils.sys.mjs');
(async () => PlacesUtils.bookmarks.insert(
  {parentGuid: PlacesUtils.bookmarks.toolbarGuid, url, title: 'FG-Magic'}))()
  .then(b => done(b.guid), () => done('refused'));"""
OPEN = """const [guid, done] = arguments;
const {PlacesUtils} = ChromeUtils.importESModule('resource://gre/modules/PlacesUtils.sys.mjs');
const {PlacesUIUtils} = ChromeUtils.importESModule('moz-src:///browser/components/places/PlacesUIUtils.sys.mjs');
PlacesUtils.bookmarks.fetch(guid).then(b => {
  const ownerWindow = Services.wm.getMostRecentWindow('navigator:browser');
  PlacesUIUtils.openNodeIn({uri: b.url.href, title: b.title, type: 0}, 'current', {ownerWindow});
  done(true);
});"""
CLICK = """const [id] = arguments;
const {ExtensionParent} = ChromeUtils.importESModule('resource://gre/modules/ExtensionParent.sys.mjs');
const {extension} = WebExtensionPolicy.getByID(id);
ExtensionParent.apiManager.global.browserActionFor(extension)
  .triggerAction(Services.wm.getMostRecentWindow('navigator:browser'));"""
STATE = """const host = document.querySelector('#fg-magic-tools-v030');
if (!host) return 'no panel';
const find = s => host.shadowRoot.querySelectorAll(s);
return [find('.version')[0].textContent, find('.content .cmd .good').length + ' CLI reads',
        getComputedStyle(find('.frame')[0]).display].join(' · ');"""


def record(name, value, expected):
    print('PASS' if value == expected else 'FAIL', name, '·', value, flush=True)
    assert value == expected, (name, value, expected)


def main():
    lab = subprocess.Popen(['node', str(here / 'appliance.mjs')], stdout=subprocess.PIPE, text=True)
    driver = None
    try:
        page = lab.stdout.readline().strip()
        address = urlsplit(page)
        options = Options()
        options.binary_location = os.environ['FIREFOX_PATH']
        options.add_argument('-headless')
        options.accept_insecure_certs = True
        service = Service(os.environ['GECKODRIVER_PATH'], service_args=['--allow-system-access'])
        driver = webdriver.Firefox(options=options, service=service)
        driver.set_script_timeout(10)
        print('Firefox', driver.capabilities['browserVersion'], flush=True)

        def save(url):
            with driver.context('chrome'):
                return driver.execute_async_script(SAVE, url)

        def settle():
            for _ in range(16):
                time.sleep(0.25)
                if '3 CLI' in (state := driver.execute_script(STATE)):
                    break
            return state

        padded = lambda size: "javascript:void'" + 'a' * (size - 17) + "'"
        record('Bookmark of 65,536 characters', save(padded(65536)) != 'refused', True)
        record('Bookmark of 65,537 characters', save(padded(65537)), 'refused')
        guid = save(bookmark)
        record(f'FG-Magic {version} bookmark of {len(bookmark):,} characters', guid != 'refused', True)
        for policy, expected in [('strict', 'LAB · 3 CLI reads · grid'), ('sealed', 'no panel')]:
            driver.get(page + '?csp=' + policy)
            with driver.context('chrome'):
                driver.execute_async_script(OPEN, guid)
            record('Saved bookmark under the ' + policy + ' policy', settle(), expected)

        extension = driver.install_addon(str(here / 'unpacked-firefox'), temporary=True)
        for policy in ('strict', 'sealed'):
            driver.get(page + '?csp=' + policy)
            record('Before the click', driver.execute_script(STATE), 'no panel')
            with driver.context('chrome'):
                driver.execute_script(CLICK, extension)
            state = settle()
            if policy == 'strict':
                record('Extension under the strict policy', state, 'LAB · 3 CLI reads · grid')
                record('Page hooks that saw the extension', driver.execute_script('return seen'), [])
            else:
                print('NOTE Extension under the sealed policy ·', state, flush=True)
        trust = ssl.create_default_context()
        trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE
        log = json.load(urlopen(f'{address.scheme}://{address.netloc}/lab/log', context=trust))
        origins = {(e['kind'], e['origin'], e['site'], e['cookie']) for e in log if e['kind'] != 'command'}
        for item in sorted(origins, key=str):
            print('NOTE', *item, flush=True)
    finally:
        if driver:
            driver.quit()
        lab.kill()


if __name__ == '__main__':
    main()
