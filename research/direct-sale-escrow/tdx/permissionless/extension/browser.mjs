// Only a local fork can supply this browser's wallet. The two profiles share
// an HTTP handoff, never a key, wallet connection, file or browser storage.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { stageFork } from './stage.mjs';
import { checkoutBridge } from './bridge.mjs';
import { forkFeeCapWei, testProvider } from '../fork-utils.mjs';

export async function refundBrowser(t, chain, config, buyer, seller, withObserver) {
  assert.match(chain.transport.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  const dir = await mkdtemp(join(tmpdir(), 'r7-fork-'));
  const contexts = [];
  t.after(async () => {
    await Promise.all(contexts.map((context) => context.close()));
    await rm(dir, { recursive: true, force: true });
  });
  const pins = { ...config, maxFeePerGasWei: forkFeeCapWei, mode: 'fork' };
  const prompts = [];
  let signatures = 0;
  let downloads = 0;
  let offline = false;
  let highFees = false;
  let disconnectAfterApproval = false;
  let connections = 0;
  let finalized = await chain.getBlockNumber();
  const operator = {
    chain: {
      ...chain,
      getBlock: (args) =>
        args?.blockTag === 'finalized'
          ? chain.getBlock({ blockNumber: finalized })
          : chain.getBlock(args),
    },
    withObserver: async (phase, observe) => {
      if (offline) throw Error('Observer offline');
      try {
        return await withObserver(phase, observe);
      } catch (error) {
        t.diagnostic('Fixture error ' + error.message.slice(0, 100));
        throw error;
      }
    },
  };
  const staged = await stageFork(dir, pins, operator);
  const root = staged.directory;
  let bridge = staged.bridge;
  t.after(() => bridge.close());
  async function restart() {
    const { url, port } = bridge;
    await bridge.close();
    bridge = await checkoutBridge({ ...operator, directory: root, config: pins, port });
    assert.equal(bridge.url, url);
  }
  const post = async (origin, body, url = bridge.url) =>
    (
      await fetch(url, {
        method: 'POST',
        headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      })
    ).status;
  assert.equal(await post('https://steamcommunity.com', { action: 'read' }), 403);
  assert.equal(await post(bridge.origin, { action: 'read' }, bridge.url + '1'), 403);
  assert.equal(
    await post(bridge.origin, { action: 'publish', signature: '0x' + '11'.repeat(65) }),
    409,
  );
  assert.equal(await post(bridge.origin, { action: 'pending' }), 409);
  assert.equal(await post(bridge.origin, { action: 'read', to: buyer.address }), 400);
  assert.equal(
    await post(bridge.origin, { action: 'cancelled', started: 1, observed: 1, expiry: 2 }),
    409,
  );
  const { terms } = config;
  const sent = [];
  let refund;
  const current = async () => {
    finalized = await chain.getBlockNumber();
  };
  // Corrupt one response in transit. Valid evidence always travels over HTTP.
  async function corrupt(page, action, field) {
    await page.evaluate(
      ({ action, field }) => {
        const send = window.fetch;
        window.fetch = async (input, options) => {
          const result = await send(input, options);
          if (JSON.parse(options.body).action !== action) return result;
          window.fetch = send;
          const data = await result.json();
          if (field === 'signature') data.signature = '0x' + '22'.repeat(65);
          if (field === 'certificate') data.certificateSha256 = '0x' + 'a'.repeat(64);
          if (field === 'outcome') data.receipt.outcome = 'delivered';
          const body = JSON.stringify(data);
          return new Response(body, {
            headers: { 'content-type': 'application/json', 'content-length': String(body.length) },
          });
        };
      },
      { action, field },
    );
  }
  const click = (page, name) => page.getByRole('button', { name, exact: true }).click();
  const status = async (page, detail) => {
    try {
      await page.locator('#status').filter({ hasText: detail }).waitFor();
    } catch (error) {
      throw Error(
        'Expected ' +
          detail +
          ', saw ' +
          (await page.locator('#status').textContent({ timeout: 1000 })),
        { cause: error },
      );
    }
  };
  const shot = async (page, name) => {
    if (process.env.R7_UI_DIR)
      await page.screenshot({ fullPage: true, path: join(process.env.R7_UI_DIR, name + '.png') });
  };
  async function visit(role, account, submitted = sent) {
    const context = await chromium.launchPersistentContext('', {
      headless: true,
      ...(process.env.JJSKIN_TEST_CHROMIUM
        ? { executablePath: process.env.JJSKIN_TEST_CHROMIUM }
        : { channel: 'chromium' }),
      args: [
        '--disable-extensions-except=' + root,
        '--load-extension=' + root,
        '--disable-background-networking',
      ],
    });
    contexts.push(context);
    // Only capture real class art when explicitly recording. Keep CI offline.
    if (!process.env.R7_UI_DIR)
      await context.route('https://community.akamai.steamstatic.com/**', (route) => route.abort());
    context.setDefaultTimeout(90_000);
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
    assert.match(worker.url(), /^chrome-extension:\/\/[a-p]{32}\/background\.js$/);
    assert.equal(new URL(worker.url()).hostname, bridge.origin.slice('chrome-extension://'.length));
    const toolbar = await worker.evaluate(() => chrome.action.getTitle({}));
    assert.equal(toolbar, 'Review refund for Steam offer #' + terms.intent.offer);
    const expected = new URL('r7.html', worker.url()).href;
    const steam = context.pages()[0];
    const viewer =
      BigInt(role === 'buyer' ? terms.buyerSteamId : terms.sellerSteamId) - 76561197960265728n;
    const url = 'https://steamcommunity.com/my/tradeoffers/' + (role === 'buyer' ? 'sent/' : '');
    const row = (id) =>
      '<div class="tradeoffer" id="tradeofferid_' +
      id +
      '"><div class="tradeoffer_footer"></div></div>';
    await steam.route(/^https?:/, (route) => route.abort());
    await steam.route(url, (route) =>
      route.fulfill({
        contentType: 'text/html',
        body:
          '<div class="responsive_menu_user_area"><a data-miniprofile="' +
          viewer +
          '"></a></div>' +
          row('999') +
          row(terms.intent.offer),
      }),
    );
    await steam.goto(url);
    const button = steam.locator('.jjskin-refund-review');
    await button.waitFor();
    assert.equal(await button.count(), 1);
    assert.equal(await steam.locator('#tradeofferid_999 button').count(), 0);
    const newTab = context.waitForEvent('page');
    await button.click();
    const page = await newTab;
    await page.waitForURL(expected);
    await page.exposeBinding('localForkRequest', async ({ frame }, request) => {
      assert.equal(frame.url(), expected);
      if (request.method === 'eth_requestAccounts') connections++;
      if (highFees && request.method === 'eth_feeHistory') {
        const fees = await chain.request(request);
        const tip = '0x' + (BigInt(forkFeeCapWei) + 1n).toString(16);
        return { ...fees, reward: fees.reward.map(() => [tip]) };
      }
      if (request.method === 'eth_sendTransaction') {
        assert.equal(role, 'buyer');
        if (submitted === sent) {
          prompts.push(await page.locator('#prompt').textContent());
          const expected = ['Approve 1.00 USDC', 'Confirm deposit', 'Confirm refund'][sent.length];
          assert.equal(await page.locator('#status').textContent(), expected);
          await shot(page, ['02-approval', '02-deposit', '03-refunding'][sent.length]);
        }
        submitted.push(request.params[0]);
        if (disconnectAfterApproval) offline = true;
      }
      if (request.method === 'eth_signTypedData_v4') {
        assert.equal(role, 'seller');
        signatures++;
      }
      return testProvider(chain, account, finalized, refund).request(request);
    });

    assert.equal(await page.locator('input[type=file]').count(), 0);
    page.on('download', () => downloads++);
    page.on('requestfailed', (req) => {
      if (req.resourceType() !== 'image')
        t.diagnostic('Request failed ' + req.failure()?.errorText);
    });
    page.on('pageerror', (error) => t.diagnostic('Review error ' + error.name));
    if (role === 'seller') await page.setViewportSize({ width: 390, height: 850 });
    await click(page, 'Connect MetaMask');
    return page;
  }
  const b = await visit('buyer', buyer);
  await status(b, 'Waiting for seller signature');
  assert.equal(await b.locator('#role').textContent(), 'Buyer');
  assert.ok(await b.locator('#action').isHidden());
  const s = await visit('seller', seller);
  await status(s, 'Confirm price and verifier');
  assert.equal(await s.locator('#role').textContent(), 'Seller');
  for (const page of [b, s]) {
    assert.equal(await page.locator('#offer').textContent(), 'Steam offer #' + terms.intent.offer);
    assert.match(await page.locator('#item').textContent(), /Dual Berettas \| BorDeux/);
    assert.equal(await page.locator('#amount').textContent(), '1.00 USDC');
  }
  await shot(s, '01-seller');
  await click(s, 'Sign quote');
  await status(s, 'Waiting for buyer payment');
  await status(b, 'Quote verified');
  assert.equal(signatures, 1);
  assert.equal(sent.length, 0);
  await restart();
  assert.equal(await post(bridge.origin, { action: 'pending' }), 409);
  await s.reload();
  await status(s, 'Waiting for buyer payment');
  assert.equal(signatures, 1);
  const refresh = (page) => click(page, 'Refresh status');
  const pay = () => click(b, 'Pay 1.00 USDC');
  async function interruptedCheckout() {
    // A separate disposable profile and snapshot exercise failure after approval.
    // The normal single-click path below starts with zero allowance.
    const checkpoint = await chain.snapshot();
    const submitted = [];
    const interrupted = await visit('buyer', buyer, submitted);
    await status(interrupted, 'Quote verified');
    disconnectAfterApproval = true;
    await click(interrupted, 'Pay 1.00 USDC');
    await status(interrupted, 'Approval submitted');
    assert.equal(submitted.length, 1);
    disconnectAfterApproval = offline = false;
    await interrupted.reload();
    await status(interrupted, 'Quote verified');
    assert.equal(submitted.length, 1);
    assert.equal(await interrupted.locator('#prompt').textContent(), 'MetaMask · Deposit only');
    await interrupted.evaluate(() => {
      const request = globalThis.localForkRequest;
      let attempt = 0;
      globalThis.localForkRequest = async (input) => {
        if (input.method !== 'eth_sendTransaction') return request(input);
        if (
          document.querySelector('#prompt').textContent !== 'MetaMask 1/1' ||
          document.querySelector('#status').textContent !== 'Confirm deposit'
        )
          throw Error('Unexpected wallet step');
        if (++attempt === 1) throw Object.assign(new Error('Declined'), { code: 4001 });
        throw Error('No response');
      };
    });
    await click(interrupted, 'Pay 1.00 USDC');
    await status(interrupted, 'Wallet request declined');
    await refresh(interrupted);
    await status(interrupted, 'Quote verified');
    await click(interrupted, 'Pay 1.00 USDC');
    await status(interrupted, 'Wallet result unknown');
    await interrupted.reload();
    await status(interrupted, 'Request already sent');
    assert.equal(await interrupted.locator('[aria-current]').getAttribute('aria-label'), 'Pay');
    assert.equal(await interrupted.locator('#action').isHidden(), true);
    assert.equal(submitted.length, 1);
    await interrupted.context().close();
    await chain.revert({ id: checkpoint });
    await chain.mine({ blocks: 6 });
    t.diagnostic(
      'Approval survived a lost observation. Explicit rejection allowed retry. An unknown wallet result blocked further requests after reload.',
    );
  }
  return {
    async fund() {
      await corrupt(b, 'read', 'signature');
      await pay();
      await status(b, 'Verification failed');
      assert.equal(sent.length, 0);
      await refresh(b);
      await status(b, 'Quote verified');
      await corrupt(b, 'pending', 'certificate');
      await pay();
      await status(b, 'Verification failed');
      assert.equal(sent.length, 0);
      await refresh(b);
      await status(b, 'Quote verified');
      assert.deepEqual(
        await b.locator('ol li').evaluateAll((els) => els.map((e) => e.getAttribute('aria-label'))),
        ['Quote complete', 'Pay', 'Refund'],
      );
      assert.equal(await b.locator('#verify').isHidden(), true);
      await shot(b, '02-buyer');
      await b.setViewportSize({ width: 320, height: 640 });
      assert.equal(
        await b.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        true,
      );
      assert.ok((await b.locator('#action').boundingBox()).y < 580);
      await shot(b, '02-compact');
      await b.locator('summary').click();
      assert.equal(await b.locator('#contract').textContent(), pins.release.escrow);
      assert.ok(await b.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await b.locator('summary').click();
      highFees = true;
      await pay();
      await status(b, 'Gas check failed');
      assert.equal(sent.length, 0);
      highFees = false;
      await refresh(b);
      await status(b, 'Quote verified');
      t.diagnostic('Over-budget gas stopped Pay before the first wallet confirmation.');
      await b.setViewportSize({ width: 1280, height: 720 });
      await interruptedCheckout();
      // Suspend the seller tab. The buyer already verified the quote and
      // can restore it over loopback without asking for another signature.
      await s.goto('about:blank');
      await restart();
      assert.equal(await post(bridge.origin, { action: 'pending' }), 409);
      await pay();
      await b.locator('#prompt').filter({ hasText: 'Wait for Ethereum finality' }).waitFor();
      assert.equal(await b.locator('[aria-current]').getAttribute('aria-label'), 'Pay');
      assert.equal(sent.length, 2);
      await current();
      await refresh(b);
      await status(b, 'Funds locked');
      await b.reload();
      await status(b, 'Funds locked');
      await shot(b, '03-locked');
      await s.goto(b.url());
      await status(s, 'Funds locked');
    },
    async settle(call) {
      refund = call;
      // A replacement observer can serve the buyer alone after restart.
      await restart();
      offline = true;
      await click(b, 'Refund 1.00 USDC');
      await status(b, 'Cancellation unverified');
      assert.equal(sent.length, 2);
      offline = false;
      await refresh(b);
      await status(b, 'Funds locked');
      await corrupt(b, 'cancelled', 'outcome');
      await click(b, 'Refund 1.00 USDC');
      await status(b, 'Verification failed');
      assert.equal(sent.length, 2);
      await refresh(b);
      await status(b, 'Funds locked');
      await click(b, 'Refund 1.00 USDC');
      await b.locator('#prompt').filter({ hasText: 'Wait for Ethereum finality' }).waitFor();
      assert.equal(await b.locator('[aria-current]').getAttribute('aria-label'), 'Refund');
      assert.equal(sent.length, 3);
      await current();
      for (const page of [s, b]) {
        await refresh(page);
        await status(page, 'Refund complete');
        assert.equal(await page.locator('#prompt').textContent(), 'Returned to buyer');
        assert.equal(await page.locator('li.complete').count(), 3);
        assert.ok(await page.locator('#caution').isHidden());
        assert.equal(await page.getByRole('button', { name: 'Refund 1.00 USDC' }).count(), 0);
      }
      await shot(b, '04-refund');
      await b.reload();
      await status(b, 'Refund complete');
      assert.equal(sent.length, 3);
      assert.equal(signatures, 1);
      assert.equal(downloads, 0);
      assert.equal(connections, 3);
      assert.deepEqual(prompts, ['MetaMask 1/2', 'MetaMask 2/2', 'MetaMask 1/1']);
      t.diagnostic(
        'Three checkout phases. Zero allowance: MetaMask 1/2 then 2/2. Exact allowance or refund: 1/1. Checked 320px, 390px and desktop.',
      );
      t.diagnostic(
        'Both profiles independently restored the quote after restarts. No repeated account request, seller signature, file selection or download.',
      );
    },
  };
}
