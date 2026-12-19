import assert from 'node:assert/strict';
import test from 'node:test';
import { proveTrade, steamConfig } from './extension/prover.mjs';

const synthetic = 'test-only-redaction-check-for-local-requests';
function fixture(payload, mutate = (s) => s) {
  const calls = [];
  let sent, recv;
  const prover = {
    async send_request(_, { uri, method, headers }) {
      calls.push('send');
      assert.equal(method, 'GET');
      assert.equal(Buffer.from(headers.get('host')).toString(), steamConfig.server_name);
      sent = Buffer.from(mutate('GET ' + uri + ' HTTP/1.1\r\n\r\n'));
      recv = Buffer.from('HTTP/1.1 200 OK\r\n\r\n' + JSON.stringify({ response: payload }));
      return { status: 200 };
    },
    transcript: () => ({ sent, recv }),
    async reveal(ranges) {
      calls.push('reveal');
      assert.equal(ranges.server_identity, true);
      assert.deepEqual(ranges.recv, [{ start: 0, end: recv.length }]);
      const [first, last] = ranges.sent;
      assert.equal(first.start, 0);
      assert.equal(last.end, sent.length);
      assert.equal(sent.subarray(first.end, last.start).toString(), synthetic);
    },
    async finish() {
      calls.push('finish');
    },
  };
  return { prover, calls };
}

test('both Steam queries disclose the full reply, hide only the credential and finish beta MPC', async () => {
  assert.equal(steamConfig.server_name, 'api.steampowered.com');
  assert.equal(steamConfig.root_certs, undefined);
  for (const [query, expected] of [
    [{ offer: '12' }, { offer: { tradeofferid: '12' } }],
    [{ trade: '34' }, { trades: [{ tradeid: '34' }] }],
  ]) {
    const { prover, calls } = fixture(expected);
    assert.deepEqual(await proveTrade(prover, null, query, synthetic), expected);
    assert.deepEqual(calls, ['send', 'reveal', 'finish']);
  }
});

test('ambiguous or out-of-range Steam queries cannot start a read', async () => {
  const { prover, calls } = fixture({});
  for (const query of [
    {},
    { offer: '1', trade: '2' },
    { offer: '01' },
    { trade: '18446744073709551616' },
  ]) {
    await assert.rejects(proveTrade(prover, null, query, synthetic), /Invalid Steam query/);
  }
  await assert.rejects(proveTrade(prover, null, { offer: '1' }, ''), /authorization/);
  assert.deepEqual(calls, []);
});

test('a different ID or an echoed credential stops disclosure', async () => {
  const offer = { tradeofferid: '1' };
  for (const { prover, calls } of [
    fixture({ offer: { tradeofferid: '2' } }),
    fixture({ offer, echo: synthetic }),
    fixture({ offer }, (request) => request + synthetic),
  ]) {
    await assert.rejects(proveTrade(prover, null, { offer: '1' }, synthetic));
    assert.deepEqual(calls, ['send']);
  }
});
