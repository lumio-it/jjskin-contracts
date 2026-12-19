// Fork tests only. Exercise real TLS and framing with synthetic MPC messages.
// Each observer uses a distinct temporary TLS certificate. No Steam or cloud access.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes, X509Certificate } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import { createServer } from 'node:tls';
import { sha256 } from 'viem';

export async function fixtureObserver(t) {
  const pem = execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-subj',
      '/CN=offer.invalid',
      '-days',
      '1',
      '-keyout',
      '/dev/stdout',
      '-out',
      '/dev/stdout',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  ).toString();
  const cert = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)[0];
  const queue = [];
  const server = createServer({ cert, key: pem.replace(cert, '') }, (socket) => {
    socket.on('error', () => {});
    const expected = queue.shift();
    assert.ok(expected, 'Unexpected observer request');
    const marker = randomBytes(32);
    socket.write(marker);
    let pending = Buffer.alloc(0);
    let round = -1;
    socket.on('data', (bytes) => {
      pending = Buffer.concat([pending, bytes]);
      if (round < 0) {
        if (pending.length < 2 || pending.length < pending.readUInt16BE() + 2) return;
        assert.equal(pending.length, pending.readUInt16BE() + 2);
        const { action, anchor } = JSON.parse(pending.subarray(2));
        assert.deepEqual(action, expected.action);
        assert.deepEqual(anchor, expected.anchor);
        pending = Buffer.alloc(0);
        round = 0;
        return;
      }
      assert.deepEqual(pending, Buffer.from([round + 1]));
      pending = Buffer.alloc(0);
      const response = Buffer.concat([Buffer.from([0x70 + round]), marker]);
      if (++round < expected.rounds) return socket.write(response);
      const body = Buffer.from(JSON.stringify(expected.receipt));
      const length = Buffer.alloc(4);
      length.writeUInt32BE(body.length);
      socket.end(Buffer.concat([response, length, body]));
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    assert.equal(queue.length, 0);
  });
  return {
    cert: sha256(new X509Certificate(cert).raw),
    endpoint: { host: '127.0.0.1', port: server.address().port },
    expect(anchor, action, receipt, rounds) {
      queue.push({ anchor, action, receipt, rounds });
    },
  };
}

export function fixtureWorker(...steps) {
  let round = 0;
  return async ({ role, offer, trade, forward }) => {
    const step = steps[round];
    assert.deepEqual(
      { role, offer, trade },
      { role: step.role, offer: step.offer ?? '1001', trade: step.trade },
    );
    const port = new EventEmitter();
    const chunks = [];
    port.send = (data) => chunks.push(data);
    port.close = () => {};
    const done = forward(port);
    port.emit('message', Buffer.from([round + 1]));
    await done;
    assert.deepEqual(Buffer.concat(chunks), Buffer.from([0x70 + round++]));
    return step.data;
  };
}
