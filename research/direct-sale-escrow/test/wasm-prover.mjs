// Two explicit test modes: loopback fixtures or Steam's anonymous clock.
// No account permissions, arbitrary remote endpoints or order credentials.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WebSocketServer } from 'ws';
import { stageProver } from '../tdx/permissionless/extension/stage-prover.mjs';
import { openExtension } from '../script/chromium.mjs';

const host = '127.0.0.1';
async function stage(directory, port) {
  await stageProver(directory);
  const manifest = {
    manifest_version: 3,
    name: 'R7 local proof test',
    version: '1.0',
    background: { service_worker: 'background.js' },
    cross_origin_embedder_policy: { value: 'require-corp' },
    cross_origin_opener_policy: { value: 'same-origin' },
    content_security_policy: {
      extension_pages:
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; connect-src 'self' ws://127.0.0.1:" +
        port +
        "; base-uri 'none'",
    },
  };
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest));
  await writeFile(
    join(directory, 'background.js'),
    'chrome.runtime.onInstalled.addListener(() => {});',
  );
  await writeFile(join(directory, 'proof.html'), '<!doctype html><title>R7 prover test</title>');
  await writeFile(
    join(directory, 'worker.mjs'),
    await readFile(new URL('wasm-worker.mjs', import.meta.url)),
  );
}

export async function wasmProver(t) {
  const directory = await mkdtemp(join(tmpdir(), 'r7-prover-'));
  const server = new WebSocketServer({
    host,
    port: 0,
    perMessageDeflate: false,
    maxPayload: 16 * 1024 * 1024,
  });
  let browser;
  let reads = 0;
  t.after(async () => {
    for (const client of server.clients) client.terminate();
    server.close();
    await browser?.close();
    await rm(directory, { recursive: true, force: true });
    t.diagnostic('Chromium TLSNotary beta.1 WASM reads: ' + reads);
  });
  await once(server, 'listening');
  const port = server.address().port;
  await stage(directory, port);
  browser = await openExtension(directory);
  const worker =
    browser.serviceWorkers()[0] ??
    (await browser.waitForEvent('serviceworker', { timeout: 12000 }));
  const origin = worker.url().split('/background.js')[0];
  assert.match(origin, /^chrome-extension:\/\/[a-p]{32}$/);
  return async function read({ steamPort, root, clock = false }, body, forward) {
    if (clock) assert.equal(body, undefined);
    else assert.match(body.offer?.tradeofferid ?? body.trades[0].tradeid, /^[1-9][0-9]{0,19}$/);
    const route = '/' + randomBytes(32).toString('hex') + '/';
    const roles = new Set(['verifier', 'steam']);
    const page = await browser.newPage();
    const done = Promise.withResolvers();
    const failed = Promise.withResolvers();
    const timer = setTimeout(() => failed.reject(Error('WASM prover timed out')), 90000);
    const links = [];
    const connectPeer = (ws, req) => {
      const role = req.url.slice(route.length);
      if (req.headers.origin !== origin || !req.url.startsWith(route) || !roles.delete(role)) {
        ws.terminate();
        return;
      }
      links.push(ws);
      ws.on('error', failed.reject);
      if (role === 'verifier') {
        forward(ws).then(done.resolve, done.reject);
        return;
      }
      const stream = connect(
        clock
          ? { host: 'api.steampowered.com', port: 443, noDelay: true }
          : { host, port: steamPort, noDelay: true },
      );
      stream.on('error', failed.reject);
      if (!clock) {
        const fixture = Buffer.from(JSON.stringify({ response: body }));
        const length = Buffer.alloc(2);
        length.writeUInt16BE(fixture.length);
        stream.write(Buffer.concat([length, fixture]));
      }
      stream.on('data', (data) => ws.send(data));
      stream.on('close', () => ws.close());
      ws.on('message', (bytes) => stream.write(bytes));
      ws.on('close', () => stream.destroy());
    };
    server.on('connection', connectPeer);
    try {
      await page.goto(origin + '/proof.html');
      const args = {
        url: 'ws://127.0.0.1:' + port + route,
        ...(clock
          ? { clock: true }
          : {
              root: [...Buffer.from(root, 'hex')],
              offer: body.offer?.tradeofferid,
              trade: body.trades?.[0].tradeid,
            }),
      };
      const result = page.evaluate(
        (input) =>
          new Promise((resolve, reject) => {
            if (!crossOriginIsolated) return reject(Error('Extension isolation required'));
            const proof = new Worker('./worker.mjs', { type: 'module' });
            proof.onerror = () => reject(Error('WASM worker failed'));
            proof.onmessage = ({ data }) =>
              data.failure ? reject(Error(data.failure)) : resolve(data.result);
            proof.postMessage(input);
          }),
        args,
      );
      const [response] = await Promise.race([Promise.all([result, done.promise]), failed.promise]);
      if (!clock) assert.deepEqual(response, body);
      assert.equal(roles.size, 0);
      reads++;
      return response;
    } finally {
      clearTimeout(timer);
      server.off('connection', connectPeer);
      for (const link of links) link.terminate();
      await page.close();
    }
  };
}
