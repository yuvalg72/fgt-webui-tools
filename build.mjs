import { build, transform } from 'esbuild';
import { strToU8, zlibSync } from 'fflate';
import { createHash } from 'node:crypto';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { Script } from 'node:vm';
const version = JSON.parse(await readFile('package.json')).version;
const prefix = 'dist/FG-Magic-' + version;
await mkdir('dist', { recursive: true });
const css = await transform(await readFile('src/ui.css', 'utf8'), { loader: 'css', minify: true });
// Only the stylesheet is packed, so the shipped script stays readable. Node's own zlib can give
// different bytes on different processors, which would break the checksum comparison.
const theme = Buffer.from(zlibSync(strToU8(css.code.trim()), { level: 9, mem: 12 })).toString('base64');
const base = {
  entryPoints: ['src/main.js'],
  bundle: true,
  platform: 'browser',
  format: 'iife',
  supported: { 'template-literal': false },
  target: ['chrome100', 'firefox113'],
  charset: 'ascii',
  legalComments: 'none',
  define: { FGM_VERSION: JSON.stringify(version), FGM_THEME: JSON.stringify(theme) },
};
const notice =
  '/* FG-Magic ' +
  version +
  ' | Fork by yuvalg72 | Based on fwsec/FortiGate WebUI Tools by Danny Jung and contributors | GNU GPLv3, no warranty | see LICENSE */';
await build({
  ...base,
  outfile: prefix + '.js',
  banner: { js: notice },
});
// The copied line keeps its origin and license notice.
const compact =
  notice + (await build({ ...base, minify: true, write: false })).outputFiles[0].text.trim();
if (/[\r\n]/.test(compact)) throw Error('Bookmark must fit on one line');
new Script(compact);
// Spaces and quotes stay literal, as in the upstream bookmarklet. Escaping them costs about 8 KB.
const url =
  'javascript:' +
  compact.replace(/[%#<>\x60]/g, (x) => '%' + x.charCodeAt(0).toString(16).toUpperCase());
if (decodeURIComponent(new URL(url).href.slice(11)) !== compact) throw Error('URL round trip failed');
// Firefox refuses to save a longer bookmark (DB_URL_LENGTH_MAX in PlacesUtils).
const limit = 65536;
if (url.length > limit) throw Error('Bookmark exceeds the Firefox limit by ' + (url.length - limit));
await writeFile(prefix + '.txt', url);
const sums = [];
for (const path of [prefix + '.js', prefix + '.txt']) {
  const digest = createHash('sha256')
    .update(await readFile(path))
    .digest('hex');
  sums.push(digest + '  ' + path);
}
await writeFile('SHA256SUMS', sums.join('\n') + '\n');
console.log(prefix + '.txt', url.length, 'characters ·', limit - url.length, 'left');
