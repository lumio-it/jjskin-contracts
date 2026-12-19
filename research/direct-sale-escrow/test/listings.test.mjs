import assert from 'node:assert/strict';
import test from 'node:test';
import { sellerListings } from '../extension/infrastructure/marketplace.ts';

const steamId = '76561197960265730';
const account = { isAuthenticated: true, userId: 'user-test', steamId };
const active = {
  status: 'ACTIVE',
  sellerId: account.userId,
  steamAssetId: '600900111',
  marketHashName: 'Test sticker',
};
const reserved = { ...active, status: 'RESERVED', steamAssetId: '600900112' };
function fixture({ user = account, rows = [active, reserved], extra = 0 } = {}) {
  const calls = [];
  async function request(url, options) {
    const path = new URL(url);
    assert.equal(path.origin, 'https://jjskin.com');
    assert.equal(options.credentials, 'include');
    assert.equal(options.referrerPolicy, 'no-referrer');
    assert.equal(options.redirect, 'error');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.body, undefined);
    calls.push(path.pathname);
    const wrap = (json) => Response.json({ result: { data: { json } } });
    if (path.pathname === '/api/trpc/auth.check') {
      assert.equal(path.search, '');
      return wrap(user);
    }
    assert.equal(path.pathname, '/api/trpc/listings.myListings');
    const status = JSON.parse(path.searchParams.get('input')).json.status;
    assert.ok(['ACTIVE', 'RESERVED'].includes(status));
    assert.equal(path.search, '?input=' + encodeURIComponent(JSON.stringify({ json: { status } })));
    const listings = rows.filter((row) => row.status === status);
    return wrap({ success: true, listings, count: listings.length + extra });
  }
  return { calls, request };
}
test('matching uses individual seller asset IDs, even when every copy has the same name', async () => {
  const { request, calls } = fixture();
  assert.deepEqual(
    await sellerListings(
      [active.steamAssetId, reserved.steamAssetId, '600900113'],
      steamId,
      request,
    ),
    { status: 'checked', active: 1, reserved: 1, total: 3 },
  );
  assert.equal(calls.length, 3);
  assert.deepEqual(await sellerListings(['600900113'], steamId, request), {
    status: 'checked',
    active: 0,
    reserved: 0,
    total: 1,
  });
});
test('a seller must sign in to the matching account before listing retrieval', async () => {
  for (const [user, status] of [
    [{ isAuthenticated: false }, 'signin'],
    [{ ...account, steamId: '76561197960265729' }, 'wrong-account'],
  ]) {
    const { request, calls } = fixture({ user });
    assert.deepEqual(await sellerListings(['1'], steamId, request), { status });
    assert.deepEqual(calls, ['/api/trpc/auth.check']);
  }
});
test('incomplete data, invalid selections or unexpected ownership do not report a clear listing status', async () => {
  for (const assets of [[], ['123', '123'], ['0'], ['not-an-asset']]) {
    const { request, calls } = fixture();
    await assert.rejects(sellerListings(assets, steamId, request));
    assert.equal(calls.length, 0);
  }
  for (const changes of [{ extra: 1 }, { rows: [{ ...active, sellerId: 'other' }] }]) {
    await assert.rejects(sellerListings([active.steamAssetId], steamId, fixture(changes).request));
  }
});
