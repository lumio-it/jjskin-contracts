// Add one checkout to a private copy of the WXT distribution. No transaction
// request, release switch, endpoint or price is accepted from the Steam page.
import assert from 'node:assert/strict';
import { cp, readFile, writeFile, realpath } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { checkoutBridge } from './bridge.mjs';
import { intended } from './order.ts';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const here = fileURLToPath(new URL('.', import.meta.url));
const require = createRequire(import.meta.url);

export async function stageFork(destination, config, observer) {
  assert.equal(config.mode, 'fork');
  assert.match(observer.chain.transport.url, /^http:\/\/127\.0\.0\.1:\d+$/, 'Local fork required');
  const location = relative(await realpath(tmpdir()), await realpath(destination));
  assert.ok(location && !location.startsWith('..') && !location.includes(sep));
  const { chain, withObserver } = observer;
  intended(config);
  const out = join(destination, 'extension');
  await cp(join(root, 'dist/extension'), out, {
    recursive: true,
    force: false,
    errorOnExist: true,
  });
  const bridge = await checkoutBridge({ directory: out, config, chain, withObserver });
  try {
    await compileReview(out, config, bridge.url);
    return { directory: out, config, bridge };
  } catch (error) {
    await bridge.close();
    throw error;
  }
}

async function compileReview(out, config, url) {
  const { terms } = config;
  const file = join(out, 'manifest.json');
  const manifest = JSON.parse(await readFile(file, 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.background.service_worker, 'background.js');
  assert.equal(manifest.web_accessible_resources, undefined);
  const page = manifest.content_scripts.find((item) =>
    item.js.includes('content-scripts/trade.js'),
  );
  assert.ok(page);
  // Leave any installed marketplace extension and its stored reviews alone.
  delete manifest.key;
  // Only the private review bundle knows the order path. No new host permissions.
  const csp = manifest.content_security_policy;
  const rule = 'connect-src https://jjskin.com';
  assert.ok(csp.extension_pages.includes(rule + ';'));
  csp.extension_pages = csp.extension_pages.replace(rule, rule + ' ' + new URL(url).origin);
  manifest.action = { default_title: 'Review refund for Steam offer #' + terms.intent.offer };
  manifest.name += ' · R7 local fork';
  manifest.description = 'Review a single Steam offer and check its 1 USDC refund.';
  manifest.content_scripts.push({
    matches: page.matches,
    js: ['r7-steam.js'],
    css: ['r7-steam.css'],
  });
  const offer = terms.intent.offer;
  const options = {
    bundle: true,
    platform: 'browser',
    absWorkingDir: root,
    target: 'chrome120',
    minify: true,
    legalComments: 'eof',
  };
  const compile = (file, name, defines) =>
    build({
      ...options,
      entryPoints: [join(here, file)],
      outfile: join(out, name),
      define: defines,
    });
  await compile('steam.ts', 'r7-steam.js', {
    REVIEW_OFFER: JSON.stringify({
      offer,
      buyer: terms.buyerSteamId,
      seller: terms.sellerSteamId,
      fork: true,
    }),
  });
  await compile('worker.ts', 'r7-worker.js', { REVIEW_ID: JSON.stringify(offer) });
  const normal = await readFile(join(out, 'background.js'), 'utf8');
  await writeFile(join(out, 'background.js'), "import './r7-worker.js';\n" + normal);
  const sdk = {
    plugins: [
      {
        name: 'disposable-provider',
        setup(builder) {
          builder.onResolve({ filter: /^@metamask\/providers$/ }, () => ({
            path: 'fork',
            namespace: 'test',
          }));
          builder.onLoad({ filter: /.*/, namespace: 'test' }, () => ({
            contents:
              'export function createExternalExtensionProvider(){return {request:payload=>globalThis.localForkRequest(payload),once(){}}}',
          }));
        },
      },
    ],
  };
  await build({
    ...options,
    ...sdk,
    entryPoints: { r7: join(here, 'review.ts') },
    outdir: out,
    format: 'esm',
    splitting: true,
    chunkNames: 'chunks/r7-[hash]',
    define: { R7_ORDER: JSON.stringify(config), R7_BRIDGE: JSON.stringify(url) },
  });
  const checkout = await readFile(join(out, 'checkout.html'), 'utf8');
  const [css] = [
    ...checkout.matchAll(/<link rel="stylesheet"[^>]+href="(\/assets\/[\w-]+\.css)"/g),
  ];
  assert.ok(css);
  const html = await readFile(join(here, 'r7.html'), 'utf8');
  await writeFile(
    join(out, 'r7.html'),
    html.replace('</title>', '</title><link rel="stylesheet" href="' + css[1] + '">'),
  );
  await cp(join(here, 'r7.css'), join(out, 'r7.css'));
  await cp(join(here, 'steam.css'), join(out, 'r7-steam.css'));
  await writeFile(file, JSON.stringify(manifest));
}

function walletSdk() {
  return {
    alias: { '@metamask/providers': require.resolve('@metamask/providers') },
    inject: [join(root, 'script/provider-globals.mjs')],
  };
}

// Compile the real SDK on machines without a deployment, a wallet or an order.
// This does not materialize a usable extension or write a file.
export async function checkWalletBuild() {
  const result = await build({
    ...walletSdk(),
    entryPoints: [join(here, 'review.ts')],
    bundle: true,
    platform: 'browser',
    target: 'chrome120',
    format: 'esm',
    write: false,
    metafile: true,
  });
  const inputs = Object.keys(result.metafile.inputs).map((file) => file.replaceAll('\\', '/'));
  assert.ok(inputs.some((file) => file.includes('@metamask/providers/')));
  assert.ok(!inputs.some((file) => file.includes('tdx/replay/')), 'Legacy checkout bundled in R7');
  assert.ok(!result.outputFiles[0].text.includes('localForkRequest'));
}
