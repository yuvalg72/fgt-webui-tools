"""Check the repository's help links and issue forms without contacting GitHub."""
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

root = Path(__file__).resolve().parents[1]
forms = root / '.github' / 'ISSUE_TEMPLATE'
repo = 'https://github.com/yuvalg72/fgt-webui-tools'
support = (root / 'SUPPORT.md').read_text(encoding='utf-8')
readme = (root / 'README.md').read_text(encoding='utf-8')
links = re.compile(r'\]\(([^)\s]+)\)|(?:href|src)="([^"]+)"')
count = 0

for source in [*root.glob('*.md'), *(root / 'docs').rglob('*.md')]:
    for md, html in links.findall(source.read_text(encoding='utf-8')):
        url = urlsplit(md or html)
        if url.scheme or url.netloc:
            continue
        path = (source.parent / unquote(url.path)).resolve() if url.path else source
        assert path.is_relative_to(root) and path.exists(), (source.name, url.path)
        if url.fragment:
            headings = re.findall(r'^#+ (.+)$', path.read_text(encoding='utf-8'), re.M)
            anchors = {re.sub(r'[^\w -]', '', title.lower()).replace(' ', '-') for title in headings}
            assert unquote(url.fragment) in anchors, (source.name, url.fragment)
        count += 1

for name, label in [('bug-report', 'bug'), ('feature-request', 'enhancement')]:
    file = forms / (name + '.yml')
    form = yaml.safe_load(file.read_text(encoding='utf-8'))
    assert form['name'] and form['description'] and form['labels'] == [label], name
    for page in (support, readme):
        assert f'{repo}/issues/new?template={file.name}' in page, file.name
    fields = [field for field in form['body'] if field['type'] != 'markdown']
    assert len({field['id'] for field in fields}) == len(fields), name
    assert all(field['attributes']['label'] for field in fields), name
    privacy = next(field for field in fields if field['id'] == 'privacy')
    assert privacy['type'] == 'checkboxes' and privacy['attributes']['options'][0]['required'], name

config = yaml.safe_load((forms / 'config.yml').read_text(encoding='utf-8'))
for link in config['contact_links']:
    assert link['name'] and link['about'] and link['url'].startswith(repo + '/'), link
    if '/blob/main/' in link['url']:
        assert (root / link['url'].split('/blob/main/')[1]).is_file(), link
print(f'Checked {count} local documentation links and both issue forms.')
