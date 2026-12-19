import { test } from 'node:test';
import assert from 'node:assert/strict';
import { priceLookup } from '../extension/infrastructure/prices.ts';

const now = Date.parse('2026-12-12T06:36:08Z');
const active = (amount) => ({ amount, currency: 'USD', source: 'marketplace_active' });
const recent = {
  ...active(0.02),
  source: 'marketplace_recent',
  timestamp: '2026-09-24T15:20:21.000Z',
};
const response = (json) => Response.json({ result: { data: { json } } });
function sentNames(uri) {
  const url = new URL(uri);
  assert.equal(url.origin + url.pathname, 'https://jjskin.com/api/trpc/prices.getBatch');
  assert.deepEqual([...url.searchParams.keys()], ['input']);
  const input = JSON.parse(url.searchParams.get('input'));
  assert.deepEqual(input, { json: { marketHashNames: input.json.marketHashNames } });
  return input.json.marketHashNames;
}

test('only exact names go to JJSKIN, duplicates and overlapping requests share a lookup', async () => {
  const calls = [];
  let time = now;
  const lookup = priceLookup(
    async (url, options) => {
      calls.push(sentNames(url));
      assert.equal(options.credentials, 'omit');
      assert.equal(options.referrerPolicy, 'no-referrer');
      assert.equal(options.redirect, 'error');
      assert.equal(options.cache, 'no-store');
      assert.equal(options.body, undefined);
      assert.equal(options.headers, undefined);
      return response({ A: active(0.29), B: recent, Extra: active(7) });
    },
    () => time,
  );
  const [full, one] = await Promise.all([lookup(['A', 'A', 'B']), lookup(['B'])]);
  assert.equal(full.total, 60);
  assert.deepEqual(one.matches, [
    { cents: 2, historical: true, timestamp: Date.parse(recent.timestamp) },
  ]);
  await lookup(['A']);
  assert.deepEqual(calls, [['A', 'B']]);
  time += 120000;
  assert.equal((await lookup(['A', 'Extra'])).expires, full.expires);
  time = full.expires;
  assert.equal((await lookup(['A'])).expires, time + 300000);
  assert.deepEqual(calls, [['A', 'B'], ['Extra'], ['A']]);
});

test('unknown, non-USD, malformed and undated historical prices suppress the whole total', async () => {
  const rows = {
    Case: active(1),
    None: { ...active(5), source: 'none' },
    Foreign: { ...active(2), currency: 'EUR' },
    Negative: active(-1),
    Zero: active(0),
    Subcent: active(0.001),
    Malformed: active('1.99'),
    Future: { ...recent, timestamp: new Date(now + 120000).toISOString() },
    Missing: { ...recent, timestamp: undefined },
    Unknown: { ...recent, source: 'other' },
  };
  const lookup = priceLookup(
    async () => response(rows),
    () => now,
  );
  for (const name of [null, 'case', 'toString', ...Object.keys(rows).slice(1)]) {
    const result = await lookup(['Case', name]);
    assert.equal(result.total, null);
    assert.deepEqual(result.matches, [{ cents: 100, historical: false, timestamp: null }, null]);
  }
});

test('unresolved Dopplers, private-looking data and malformed inputs never leave the worker', async () => {
  const lookup = priceLookup(
    () => assert.fail('unexpected request'),
    () => now,
  );
  const items = [
    '★ Bayonet | Gamma Doppler (Factory New)',
    null,
    '',
    '76561198000000000',
    'https://steamcommunity.com/tradeoffer/new/?partner=1',
    'sessionid=x',
    'token=ab',
    'A\nB',
    ' A',
    'A\u202E',
  ];
  assert.deepEqual(
    (await lookup(items)).matches,
    items.map(() => null),
  );
  for (const bad of [[], Array(257).fill('a'), [{}], ['x'.repeat(257)]])
    await assert.rejects(lookup(bad));
});

test('bounds both tRPC count and encoded URL size, including multi-byte names', async () => {
  const inputs = Array.from({ length: 256 }, (_, i) =>
    i < 112 ? 'case ' + i : '★'.repeat(49) + i,
  );
  const sent = [];
  const lookup = priceLookup(
    async (uri) => {
      const names = sentNames(uri);
      assert.ok(names.length <= 100 && names.length > 0 && uri.length < 5800);
      sent.push(...names);
      return response(Object.fromEntries(names.map((name) => [name, active(0.01)])));
    },
    () => now,
  );
  assert.equal((await lookup(inputs)).total, 256);
  assert.deepEqual(sent, inputs);
});

test('errors clear the in-flight lookup for an immediate retry', async () => {
  for (const bad of [
    response(null),
    response([]),
    Response.json({ error: {} }),
    new Response(null, { status: 503 }),
  ]) {
    let first = true;
    const lookup = priceLookup(
      async () => {
        if (first) {
          first = false;
          return bad;
        }
        return response({ A: active(0.12) });
      },
      () => now,
    );
    await assert.rejects(lookup(['A']));
    assert.equal((await lookup(['A'])).total, 12);
  }
});
