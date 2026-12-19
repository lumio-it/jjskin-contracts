// The packaged extension runs in a clean profile. No real account, order or network.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { resolve } from 'node:path';
import { chromium } from 'playwright';

const dir = resolve(process.env.INLINE_EXTENSION_DIR || 'dist/extension');
const base = 'https://jjskin.com/api/';
const auth = base + 'trpc/auth.check';
const lookup = base + 'extension/trade?offer=';
const account = { isAuthenticated: true, userId: 'demo', steamId: '76561197960265729' };
const order = {
  offerId: '1001',
  role: 'buyer',
  source: 'direct',
  state: 'TRADE_SENT',
  sent: true,
  count: 1,
};
const row = (id) => `<div class="tradeoffer" id="tradeofferid_${id}">
  <div class="tradeoffer_items_ctn">
    <div class="tradeoffer_items primary"><a class="tradeoffer_avatar" data-miniprofile="1"></a>
      <div class="tradeoffer_item_list"></div></div>
    <div class="tradeoffer_items secondary"><a class="tradeoffer_avatar" data-miniprofile="2"></a>
      <div class="tradeoffer_item_list"><div class="trade_item" data-economy-item="classinfo/730/42/0"></div></div></div>
  </div><div class="tradeoffer_footer"></div></div>`;
const html =
  '<div class="responsive_menu_user_area"><a data-miniprofile="1"></a></div>' +
  row('1001') +
  row('1002');
let context, page, panel, calls, user, lookupResponse;
const unexpected = [];

before(async () => {
  context = await chromium.launchPersistentContext('', {
    ...(process.env.JJSKIN_TEST_CHROMIUM
      ? { executablePath: process.env.JJSKIN_TEST_CHROMIUM }
      : { channel: 'chromium' }),
    headless: true,
    args: [
      '--disable-extensions-except=' + dir,
      '--load-extension=' + dir,
      '--disable-background-networking',
    ],
  });
  context.setDefaultTimeout(7000);
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
  const spec = await worker.evaluate(() => chrome.runtime.getManifest());
  assert.equal(spec.manifest_version, 3);
  assert.deepEqual(spec.permissions, ['storage', 'identity']);
  assert.deepEqual(spec.host_permissions, ['https://jjskin.com/*']);
  page = context.pages()[0];
  panel = page.locator('#tradeofferid_1001 details');
  await context.route('**/*', (route) => {
    const req = route.request();
    const url = req.url();
    if (url.startsWith('chrome-extension://')) return route.continue();
    if (req.isNavigationRequest() && url.startsWith('https://steamcommunity.com/my/tradeoffers/'))
      return route.fulfill({ contentType: 'text/html', body: html });
    if (url.includes('/economy/') || url.endsWith('/favicon.ico')) return route.abort();
    if (req.method() === 'GET' && !req.headers().referer) {
      calls.push(url);
      if (url === auth) return route.fulfill({ json: { result: { data: { json: user } } } });
      if (url === lookup + '1001') return lookupResponse(route);
    }
    unexpected.push(new URL(url).pathname);
    return route.abort();
  });
});
after(async () => {
  await context?.close();
  assert.deepEqual(unexpected, []);
});
test('an unpinned Chrome release cannot show a payment or open a wallet from a receipt URL', async () => {
  const receipt = await context.newPage();
  try {
    const worker = context.serviceWorkers()[0];
    await receipt.goto(new URL('checkout.html#receipt/0x' + 'a1'.repeat(32), worker.url()).href);
    await receipt.getByText('USDC deposits unavailable').waitFor();
    assert.equal(await receipt.locator('button:visible, a:visible, section:visible').count(), 0);
    assert.deepEqual(await receipt.evaluate(() => chrome.storage.session.get(null)), {});
  } finally {
    await receipt.close();
  }
});
async function visit(identity = account, respond = (route) => route.fulfill({ json: order })) {
  user = identity;
  calls = [];
  lookupResponse = respond;
  await page.goto('https://steamcommunity.com/my/tradeoffers/sent/?token=example');
  await panel.waitFor();
}

test('one real expansion checks one row and a marketplace match removes P2P', async () => {
  await visit();
  const summary = panel.locator('summary');
  await summary.evaluate((el) => el.click());
  await panel.locator('.jjskin-prices').waitFor({ state: 'attached' });
  await summary.evaluate((el) => el.click());
  assert.deepEqual(calls, []);
  await summary.press('Enter');
  await panel.getByText('JJSKIN marketplace', { exact: true }).waitFor();
  assert.deepEqual(calls, [auth, lookup + '1001', auth]);
  assert.equal(await panel.locator('.jjskin-discuss, .jjskin-confirm').count(), 0);
  assert.equal(await panel.getByRole('link').getAttribute('href'), 'https://jjskin.com/trades');
  assert.match(await panel.innerText(), /Trade sent/);
  await page
    .locator('[data-miniprofile]')
    .first()
    .evaluate((el) => (el.dataset.miniprofile = '3'));
  await panel.getByText('JJSKIN marketplace', { exact: true }).waitFor({ state: 'detached' });
  assert.deepEqual(calls, [auth, lookup + '1001', auth]);
});

test('a signed-out trader can discuss the price without a marketplace order request', async () => {
  await visit({ isAuthenticated: false });
  await panel.locator('summary').click();
  await panel.getByRole('button', { name: 'Discuss price' }).waitFor();
  assert.deepEqual(calls, [auth]);
  assert.equal(await panel.locator('.jjskin-confirm').count(), 0);
});

test('reopening after a marketplace account change discards the old order', async () => {
  await visit();
  const summary = panel.locator('summary');
  await summary.click();
  await panel.getByText('JJSKIN marketplace', { exact: true }).waitFor();
  await summary.press('Enter');
  user = { ...account, steamId: '76561197960265730' };
  await summary.press('Enter');
  await panel.getByText(/same Steam account/).waitFor();
  assert.doesNotMatch(await panel.innerText(), /Trade sent/i);
  assert.equal(await panel.locator('.jjskin-discuss:visible,.jjskin-confirm').count(), 0);
  assert.deepEqual(calls, [auth, lookup + '1001', auth, auth]);
});

test('an ambiguous match permits only a price discussion and is rechecked on reopen', async () => {
  await visit(account, (route) =>
    route.fulfill({ status: 404, json: { error: 'No unique order' } }),
  );
  const summary = panel.locator('summary');
  await summary.click();
  await panel.getByRole('button', { name: 'Discuss price' }).waitFor();
  assert.match(await panel.innerText(), /No unique marketplace match/);
  assert.equal(await panel.locator('.jjskin-confirm').count(), 0);
  await summary.click();
  lookupResponse = (route) => route.fulfill({ json: order });
  await summary.click();
  await panel.getByText('JJSKIN marketplace', { exact: true }).waitFor();
  assert.equal(await panel.locator('.jjskin-discuss, .jjskin-confirm').count(), 0);
  assert.deepEqual(calls, [auth, lookup + '1001', auth, lookup + '1001', auth]);
});

test('a conflicting role, mismatched account or failed check cannot open P2P', async () => {
  for (const [identity, response, message] of [
    [account, { json: { ...order, sent: false } }, /direction/],
    [{ ...account, steamId: '76561197960265730' }, {}, /same Steam account/],
    [account, { status: 503 }, /unavailable/i],
  ]) {
    await visit(identity, (route) => route.fulfill(response));
    await panel.locator('summary').click();
    await panel.locator('.jjskin-market [aria-live]').filter({ hasText: message }).waitFor();
    assert.equal(await panel.locator('.jjskin-discuss:visible,.jjskin-confirm').count(), 0);
  }
});

test(
  'a late result cannot overwrite the replacement row or enable a payment',
  { timeout: 20000 },
  async () => {
    const pending = Promise.withResolvers();
    await visit(account, (route) => pending.resolve(route));
    await panel.locator('summary').click();
    const route = await pending.promise;
    assert.equal(await panel.locator('.jjskin-discuss:visible').count(), 0);
    await page.locator('#tradeofferid_1001').evaluate((el) => (el.id = 'tradeofferid_1003'));
    const replacement = page.locator('#tradeofferid_1003 details');
    await replacement.getByText('#1003').waitFor();
    const done = context.waitForEvent('response', { predicate: (r) => r.url() === auth });
    await route.fulfill({ json: order });
    await done;
    assert.doesNotMatch(await replacement.innerText(), /marketplace order|Trade sent|1001/i);
    assert.deepEqual(calls, [auth, lookup + '1001', auth]);
  },
);

test('after the MV3 worker stops an expanded row rechecks the viewer before showing an order', async () => {
  await visit();
  const summary = panel.locator('summary');
  await summary.click();
  await panel.getByText('JJSKIN marketplace', { exact: true }).waitFor();
  await summary.click();
  await panel.getByText('JJSKIN marketplace', { exact: true }).waitFor({ state: 'detached' });
  const cdp = await context.newCDPSession(page);
  try {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const worker = targetInfos.find(
      (t) =>
        t.type === 'service_worker' &&
        /^chrome-extension:\/\/[a-p]{32}\/background\.js$/.test(t.url),
    );
    assert.ok(worker);
    const { success } = await cdp.send('Target.closeTarget', { targetId: worker.targetId });
    assert.ok(success);
    await page.waitForFunction(() => !document.querySelector('#tradeofferid_1001 details').open);
    const deadline = Date.now() + 3000;
    while (
      (await cdp.send('Target.getTargets')).targetInfos.some((t) => t.targetId === worker.targetId)
    ) {
      assert.ok(Date.now() < deadline, 'The original service worker is still running');
      await new Promise((resolve) => setTimeout(resolve, 30));
    }
    calls = [];
    user = { ...account, steamId: '76561197960265730' };
    await summary.click();
    await panel.getByText(/same Steam account/).waitFor();
    assert.deepEqual(calls, [auth]);
    assert.equal(await panel.locator('.jjskin-discuss:visible,.jjskin-confirm').count(), 0);
    assert.doesNotMatch(await panel.innerText(), /Trade sent/i);
  } finally {
    await cdp.detach();
  }
});

test('a second tab restores the exact offer, disconnects from a closed row and renders local fonts', async () => {
  await visit({ isAuthenticated: false });
  await context.route('https://jjskin.com/api/p2p/v1/availability', async (route) => {
    const id = new URL(context.serviceWorkers()[0].url()).hostname;
    await route.fulfill({ json: { extensionId: id, protocol: 'PriceMessage/1' } });
  });
  await panel.locator('summary').click();
  const open = panel.getByRole('button', { name: 'Discuss price' });
  await open.waitFor();
  const [discussion] = await Promise.all([context.waitForEvent('page'), open.click()]);
  try {
    await discussion.getByText('Steam offer #1001').waitFor();
    await discussion.getByRole('button', { name: 'Continue with Steam' }).waitFor();
    const fonts = await discussion.evaluate(async () => {
      await document.fonts.ready;
      return Promise.all(
        ['JJSKIN DM Sans', 'JJSKIN Space Grotesk'].map(async (font) => {
          const loaded = await document.fonts.load('500 16px "' + font + '"');
          return loaded.length > 0 && loaded.every((face) => face.status === 'loaded');
        }),
      );
    });
    assert.deepEqual(fonts, [true, true]);
    const earlyWalletLoads = await discussion.evaluate(
      () =>
        performance
          .getEntriesByType('resource')
          .filter((r) => r.name.includes('metamask-browser-provider')).length,
    );
    assert.equal(earlyWalletLoads, 0);
    await page
      .locator('#tradeofferid_1001 .tradeoffer_items_ctn')
      .evaluate((el) => el.classList.add('inactive'));
    await panel.waitFor({ state: 'detached' });
    await discussion.reload();
    await discussion.getByText(/Open an active request/).waitFor();
    assert.equal(await discussion.locator('#buttons button').count(), 0);
  } finally {
    await discussion.close();
  }
});
