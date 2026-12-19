import assert from 'node:assert/strict';
import test from 'node:test';
import { lookupForViewer } from '../extension/infrastructure/marketplace.ts';

const account = { isAuthenticated: true, steamId: '76561197960265729', userId: 'fixture' };
const auth = 'https://jjskin.com/api/trpc/auth.check';
const lookup = 'https://jjskin.com/api/extension/trade?offer=1001';
const order = {
  offerId: '1001',
  role: 'buyer',
  source: 'direct',
  state: 'TRADE_SENT',
  sent: true,
  count: 1,
};
const identity = (json) => Response.json({ result: { data: { json } } });

function fixture(...responses) {
  const calls = [];
  async function request(url, options) {
    calls.push(url);
    assert.equal(options.credentials, 'include');
    assert.equal(options.redirect, 'error');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.referrerPolicy, 'no-referrer');
    assert.equal(options.body, undefined);
    return responses.shift();
  }
  return { request, calls };
}

test('a signed-out or mismatched account sends no Steam offer number', async () => {
  for (const [user, status] of [
    [{ isAuthenticated: false }, 'signin'],
    [{ ...account, steamId: '76561197960265730' }, 'wrong-account'],
  ]) {
    const { request, calls } = fixture(identity(user));
    assert.deepEqual(await lookupForViewer('1001', account.steamId, request), { status });
    assert.deepEqual(calls, [auth]);
  }
});

test('the same account must own the lookup before and after the result', async () => {
  const { request, calls } = fixture(identity(account), Response.json(order), identity(account));
  assert.deepEqual(await lookupForViewer('1001', account.steamId, request), {
    ...order,
    status: 'found',
  });
  assert.deepEqual(calls, [auth, lookup, auth]);
  const switched = fixture(identity(account), Response.json(order), identity({ isAuthenticated: false }));
  assert.deepEqual(await lookupForViewer('1001', account.steamId, switched.request), {
    status: 'wrong-account',
  });
});

test('ambiguous matches and service failures never assert a marketplace or a funded trade', async () => {
  for (const [response, status] of [
    [Response.json({ error: 'No unique order' }, { status: 404 }), 'unknown'],
    [new Response('unavailable', { status: 503 }), 'unavailable'],
    [new Response('no route', { status: 404 }), 'unavailable'],
  ]) {
    const { request, calls } = fixture(identity(account), response);
    assert.deepEqual(await lookupForViewer('1001', account.steamId, request), { status });
    assert.deepEqual(calls, [auth, lookup]);
  }
});
