import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const read = (file) => readFileSync(file, 'utf8');
const { version } = JSON.parse(read('package.json'));
const lock = JSON.parse(read('package-lock.json'));
assert.match(version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
assert.equal(lock.version, version);
assert.equal(lock.packages[''].version, version);

const prefix = 'dist/FG-Magic-' + version;
assert.deepEqual(git('ls-files', 'dist').split('\n'), [prefix + '.js', prefix + '.txt']);
for (const file of ['README.md', 'docs/getting-started.md']) {
  assert.ok(read(file).includes(prefix + '.txt'), 'Update the bookmark link in ' + file);
}
assert.equal(read('docs/verification.md').split(/\r?\n/)[0], '# Verification record for ' + version);

// GitHub checks out a test merge for PRs. Its first parent is the target branch.
const base = process.argv[2] || 'HEAD';
const previous = JSON.parse(git('show', base + ':package.json')).version;
const changed = git('diff', '--name-only', base, '--', 'dist');
if (changed || version !== previous) {
  assert.ok(
    version.localeCompare(previous, 'en', { numeric: true }) > 0,
    'Bump the FG-Magic version before distributing a changed build. Previous version ' + previous,
  );
}
console.log('FG-Magic version verified', previous, '→', version);
