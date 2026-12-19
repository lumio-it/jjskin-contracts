// One checkout per local bridge. This process has no wallet and
// never accepts a target URL, raw Steam response, proof or transaction.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { realpath } from 'node:fs/promises';
import { createServer } from 'node:http';
import { z } from 'zod';
import { checkQuote, intended } from './order.ts';
import { paymentState } from './receipt.ts';
import { observeRefundTest } from './observe.mjs';
import { restoreOpening, signatureSchema, timestamp } from '../orders.ts';

const action = z.discriminatedUnion('action', [
  z.strictObject({ action: z.literal('read') }),
  z.strictObject({ action: z.literal('publish'), signature: signatureSchema }),
  z.strictObject({ action: z.literal('pending') }),
  z.strictObject({
    action: z.literal('cancelled'),
    started: timestamp,
    observed: timestamp,
    expiry: timestamp,
  }),
]);

// Unpacked builds without a manifest key use the canonical directory on macOS and Linux.
async function extensionOrigin(directory) {
  const digest = createHash('sha256')
    .update(await realpath(directory))
    .digest('hex');
  return (
    'chrome-extension://' +
    digest.slice(0, 32).replace(/./g, (c) => String.fromCharCode(97 + parseInt(c, 16)))
  );
}

function handoff(config, chain, withObserver) {
  const { orderId, release, terms } = config;
  const { version } = intended(config);
  let signature = null;
  let busy = false;
  return async function dispatch(request) {
    if (request.action === 'read') return { signature };
    if (busy) throw Error('Checkout in progress');
    busy = true;
    try {
      if (request.action === 'publish') {
        const next = await checkQuote(config, { orderId, version, signature: request.signature });
        if (!signature) {
          assert.equal((await paymentState(chain, config)).phase, 'open');
          signature = next;
        }
        return { signature };
      }
      const cancel = request.action === 'cancelled';
      if (!cancel) assert.ok(signature);
      const saved = cancel
        ? restoreOpening(
            {
              ...terms,
              orderId,
              started: request.started,
              observed: request.observed,
              expiry: request.expiry,
            },
            release,
            orderId,
          ).opening
        : undefined;
      assert.equal((await paymentState(chain, config)).phase, cancel ? 'funded' : 'open');
      return await withObserver(request.action, ({ source, prove }) =>
        observeRefundTest({ chain, config, source, prove }, saved),
      );
    } finally {
      busy = false;
    }
  };
}

export async function checkoutBridge({ directory, config, chain, withObserver, port = 0 }) {
  assert.equal(typeof withObserver, 'function');
  const origin = await extensionOrigin(directory);
  const dispatch = handoff(config, chain, withObserver);
  const path = '/r7/' + config.orderId + '/' + intended(config).version;
  const server = createServer({ requestTimeout: 10000, headersTimeout: 5000 }, async (req, res) => {
    const end = (status, body = '') => {
      res.setHeader('Content-Length', Buffer.byteLength(body));
      res.writeHead(status);
      res.end(body);
    };
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (
      req.headers.host !== host ||
      req.headers.origin !== origin ||
      req.url !== path ||
      req.headers.cookie ||
      req.headers.authorization
    )
      return end(403);
    res.setHeader('Access-Control-Allow-Origin', origin);
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'POST');
      res.setHeader('Access-Control-Allow-Headers', 'content-type');
      return end(204);
    }
    const size = Number(req.headers['content-length']);
    if (
      req.method !== 'POST' ||
      req.headers['content-type'] !== 'application/json' ||
      !Number.isInteger(size) ||
      size < 1 ||
      size > 512
    )
      return end(400);
    let request;
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      request = action.parse(JSON.parse(Buffer.concat(chunks).toString()));
    } catch {
      return end(400);
    }
    try {
      return end(200, JSON.stringify(await dispatch(request)));
    } catch {
      // Never send provider errors, raw Steam responses or worker output to a browser.
      return end(409);
    }
  });
  server.maxConnections = 8;
  server.listen(port, '127.0.0.1');
  await once(server, 'listening');
  const host = '127.0.0.1:' + server.address().port;
  return {
    url: 'http://' + host + path,
    port: server.address().port,
    origin,
    close: () =>
      new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections();
      }),
  };
}
