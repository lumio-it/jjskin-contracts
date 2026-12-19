// WXT owns the MV3 build. Only verified release assets enter the deterministic ZIP.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join, relative, resolve, sep } from 'node:path';
import { zipSync } from 'fflate';

const root = fileURLToPath(new URL('../', import.meta.url));
const source = join(root, 'extension');
const dir = join(root, 'dist', 'extension');
const output = resolve(process.argv[2] || 'out');
const metadata = JSON.parse(await readFile(join(source, 'manifest.json'), 'utf8'));
const { version } = metadata;
assert.equal(version, JSON.parse(await readFile(join(root, 'package.json'), 'utf8')).version);
// Keep stdout machine readable for the local test runner.
execFileSync(
  process.execPath,
  [join(root, 'node_modules/wxt/bin/wxt.mjs'), 'build', '-b', 'chrome'],
  {
    cwd: root,
    stdio: ['ignore', 2, 2],
  },
);
const files = new Map();
for (const entry of await readdir(dir, { recursive: true, withFileTypes: true })) {
  if (entry.isDirectory()) continue;
  const file = join(entry.parentPath, entry.name);
  const name = relative(dir, file).split(sep).join('/');
  assert.ok(
    entry.isFile() &&
      /^(?:manifest\.json|background\.js|(?:checkout|discuss|inspector)\.html|jjskin\.png|logo-full\.svg|content-scripts\/(?:steam-items\.js|trade\.(?:css|js))|chunks\/[\w-]+\.js|assets\/[\w-]+\.(?:css|woff2))$/.test(
        name,
      ),
    'Unexpected production output ' + name,
  );
  files.set(name, await readFile(file));
}
// Measure startup code separately from assets and extension-only wallet chunks.
const trade = files.get('content-scripts/trade.js');
const bridge = files.get('content-scripts/steam-items.js');
assert.ok(trade.length + bridge.length <= 48 * 1024, 'Steam startup JavaScript exceeded 48 KiB');
for (const page of ['discuss', 'checkout']) {
  assert.ok(
    !files.get(page + '.html').includes('metamask-browser-provider'),
    'Wallet must load on demand',
  );
}
const manifest = JSON.parse(files.get('manifest.json'));
for (const [key, value] of Object.entries(metadata)) assert.deepEqual(manifest[key], value, key);
assert.equal(manifest.manifest_version, 3);
assert.equal(manifest.background.service_worker, 'background.js');
assert.equal(manifest.action?.default_popup, undefined);
assert.equal(manifest.web_accessible_resources, undefined);
assert.deepEqual(manifest.host_permissions, ['https://jjskin.com/*']);
assert.deepEqual(manifest.permissions, ['storage', 'identity']);
for (const name of ['LICENSE', 'OFL-DM-Sans.txt', 'OFL-Space-Grotesk.txt'])
  files.set(name, await readFile(join(source, name)));

const { packages } = JSON.parse(await readFile(join(root, 'package-lock.json'), 'utf8'));
const notices = [];
for (const dir of Object.keys(packages).sort()) {
  const pkg = packages[dir];
  // TypeScript is also an optional peer of viem. Neither its compiler
  // nor platform-specific executables are bundled in the browser.
  if (
    !dir ||
    pkg.dev ||
    dir === 'node_modules/typescript' ||
    dir.startsWith('node_modules/@typescript/')
  )
    continue;
  const names = await readdir(join(root, dir));
  const licenses = names.filter((name) => /^(licen[cs]e|notice)([._-]|$)/i.test(name)).sort();
  if (!licenses.length) throw new Error('Missing license text for ' + dir);
  notices.push(dir.split('node_modules/').at(-1) + '@' + pkg.version, pkg.resolved);
  for (const name of licenses) notices.push(await readFile(join(root, dir, name), 'utf8'));
}
files.set('THIRD_PARTY_NOTICES.txt', Buffer.from(notices.join('\n\n')));

await mkdir(output, { recursive: true });
const archive = join(output, 'jjskin-steam-' + version + '.zip');
const sorted = Object.fromEntries([...files.keys()].sort().map((name) => [name, files.get(name)]));
await writeFile(archive, zipSync(sorted, { level: 9, mtime: new Date(2020, 0, 1) }));
for (const name of [
  'LICENSE',
  'OFL-DM-Sans.txt',
  'OFL-Space-Grotesk.txt',
  'THIRD_PARTY_NOTICES.txt',
]) {
  await writeFile(join(dir, name), files.get(name));
}
console.log(archive);
