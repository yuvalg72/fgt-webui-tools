// Assemble unpacked extensions from the same readable bundle the bookmarklet ships.
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const here = new URL('./', import.meta.url);
const root = new URL('../../', here);
const { version } = JSON.parse(await readFile(new URL('package.json', root)));
const shared = JSON.parse(await readFile(new URL('manifest.json', here)));
const { minimum_chrome_version, ...common } = shared;
const targets = {
  unpacked: shared,
  'unpacked-firefox': {
    ...common,
    background: { scripts: ['background.js'] },
    browser_specific_settings: {
      gecko: {
        id: 'fg-magic-experiment@example.invalid',
        strict_min_version: '140.0',
        data_collection_permissions: { required: ['none'] },
      },
    },
  },
};
for (const [name, manifest] of Object.entries(targets)) {
  const out = new URL(name + '/', here);
  await mkdir(out, { recursive: true });
  await copyFile(new URL(`dist/FG-Magic-${version}.js`, root), new URL('core.js', out));
  await copyFile(new URL('background.js', here), new URL('background.js', out));
  await copyFile(new URL('LICENSE', root), new URL('LICENSE', out));
  await writeFile(
    new URL('manifest.json', out),
    JSON.stringify({ ...manifest, version }, null, 2) + '\n',
  );
  console.log(fileURLToPath(out));
}
