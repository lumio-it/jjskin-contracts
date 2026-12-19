import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { fileURLToPath } from 'node:url';
const source =
  process.env.INLINE_EXTENSION_DIR || fileURLToPath(new URL('../dist/extension', import.meta.url));

export function openExtension(dir = source) {
  return chromium.launchPersistentContext('', {
    headless: process.env.JJSKIN_GUIDED !== '1',
    channel: 'chromium',
    viewport: { width: 390, height: 650 },
    args: [
      '--disable-extensions-except=' + dir,
      '--load-extension=' + dir,
      '--disable-background-networking',
    ],
  });
}

export async function openInspector(dir = source) {
  const ctx = await openExtension(dir);
  try {
    const page = ctx.pages()[0];
    const requests = [];
    page.on('request', (r) => {
      if (/^https?:/.test(r.url())) requests.push(r.method());
    });
    // Chromium canonicalizes symlinks such as /tmp on macOS. Use the
    // registered worker instead of guessing the ID from the input path.
    const worker =
      ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent('serviceworker', { timeout: 10000 }));
    assert.match(worker.url(), /^chrome-extension:\/\/[a-p]{32}\/background\.js$/);
    await page.goto(new URL('inspector.html', worker.url()).href);
    const manifest = await page.evaluate(() => chrome.runtime.getManifest());
    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.action?.default_popup, undefined);
    assert.deepEqual(manifest.host_permissions, ['https://jjskin.com/*']);
    assert.deepEqual(manifest.permissions, ['storage', 'identity']);
    async function load(input) {
      await page.locator('#file').setInputFiles({
        name: 'snapshot.json',
        mimeType: 'application/json',
        buffer: Buffer.from(JSON.stringify(input)),
      });
      await page.waitForFunction(() => !document.querySelector('button').disabled);
      assert.deepEqual(requests, []);
      return page.locator('section').textContent();
    }
    return {
      page,
      load,
      close: () => ctx.close(),
      version: ctx.browser()?.version() ?? chromium.name(),
    };
  } catch (err) {
    await ctx.close();
    throw err;
  }
}
