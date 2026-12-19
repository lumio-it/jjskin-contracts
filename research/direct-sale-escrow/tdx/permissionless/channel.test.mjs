import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import { openChannel } from '../channel.mjs';

function peer(chunks) {
  const writes = [];
  return {
    writes,
    iterator: () => chunks,
    write: (data) => writes.push(data),
  };
}

function worker() {
  const port = new EventEmitter();
  port.received = [];
  port.send = (bytes) => port.received.push(bytes);
  port.close = () => assert.equal(port.listenerCount('message'), 0);
  return port;
}

test('two MPC rounds handle split lengths, arbitrary binary suffixes and a coalesced receipt', async () => {
  const buyer = worker();
  const seller = worker();
  const payload = Buffer.from('R7TLSN01R');
  async function* chunks() {
    yield Buffer.from('R7TLS');
    yield Buffer.from('N01');
    buyer.emit('message', Buffer.from([42]));
    yield Buffer.from([0]);
    yield Buffer.from([payload.length, ...payload]);
    // The peer waits for the complete last byte before it sends the next frame.
    assert.deepEqual(buyer.received, [payload]);
    yield Buffer.from([0, 0, 0, 2, 0]);
    yield Buffer.from([255, 0, 0, 0, 0, 0, 2, 123, 125]);
  }
  const socket = peer(chunks());
  const channel = await openChannel(socket, {});
  await channel.forward(buyer);
  await channel.forward(seller);
  assert.deepEqual(seller.received, [Buffer.from([0, 255])]);
  assert.deepEqual(await channel.receipt(), {});
  assert.deepEqual(socket.writes, [Buffer.from([0, 2, 123, 125]), Buffer.from([42])]);
});

test('incompatible protocol and oversized orders stop before writing an opening', async () => {
  const legacy = peer([Buffer.alloc(32)].values());
  await assert.rejects(openChannel(legacy, {}), /protocol/);
  assert.deepEqual(legacy.writes, []);
  const current = peer([Buffer.from('R7TLSN01')].values());
  await assert.rejects(openChannel(current, 'x'.repeat(8192)), /Request size/);
  assert.deepEqual(current.writes, []);
});

test('oversized or truncated frames and invalid receipt lengths stop the relay', async () => {
  function start(bytes) {
    return openChannel(peer([Buffer.from('R7TLSN01'), Buffer.from(bytes)].values()), {});
  }
  await assert.rejects((await start([64, 1])).forward(worker()), /frame size/);
  await assert.rejects((await start([0, 2, 1])).forward(worker()), /closed/);
  await assert.rejects((await start([0, 0, 0, 0])).receipt(), /Receipt size/);
  await assert.rejects((await start([0, 0, 32, 1])).receipt(), /Receipt size/);
});
