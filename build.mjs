import { build, transform } from 'esbuild';
import { createHash } from 'node:crypto';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { Script } from 'node:vm';
const version = JSON.parse(await readFile('package.json')).version;
const prefix = 'dist/FG-Magic-' + version;
await mkdir('dist', { recursive: true });
const css = await transform(await readFile('src/ui.css', 'utf8'), { loader: 'css', minify: true });
const base = {
  entryPoints: ['src/main.js'],
  bundle: true,
  platform: 'browser',
  format: 'iife',
  supported: { 'template-literal': false },
  target: ['chrome100', 'firefox102'],
  charset: 'ascii',
  legalComments: 'none',
  define: { FGM_VERSION: JSON.stringify(version), FGM_THEME: JSON.stringify(css.code.trim()) },
};
await build({
  ...base,
  outfile: prefix + '.js',
  banner: {
    js:
      '/* FG-Magic ' +
      version +
      ' | Fork by yuvalg72 | Based on fwsec/FortiGate WebUI Tools by Danny Jung and contributors | GNU GPLv3 | see LICENSE */',
  },
});
const compact = (await build({ ...base, minify: true, write: false })).outputFiles[0].text.trim();
if (/[\r\n]/.test(compact)) throw Error('Bookmark must fit on one line');
new Script(compact);
const url =
  'javascript:' +
  compact.replace(/[%#\x20"<>\x60]/g, (x) => '%' + x.charCodeAt(0).toString(16).toUpperCase());
if (decodeURIComponent(new URL(url).href.slice(11)) !== compact) throw Error('URL round trip failed');
await writeFile(prefix + '.txt', url);
const sums = [];
for (const path of [prefix + '.js', prefix + '.txt']) {
  const digest = createHash('sha256')
    .update(await readFile(path))
    .digest('hex');
  sums.push(digest + '  ' + path);
}
await writeFile('SHA256SUMS', sums.join('\n') + '\n');
console.log(prefix + '.txt', url.length, 'bytes');
