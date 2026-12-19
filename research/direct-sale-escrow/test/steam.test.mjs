import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inspectOffer } from '../extension/steam.mjs';
import { inspect, compareOrder, buyerDraft } from '../extension/observation.mjs';
import { fixture } from '../script/steam-fixture.mjs';
import { checkPair } from '../script/pending-pair.mjs';
import { openInspector } from '../script/chromium.mjs';

const offerId = '9123456789';
const terms = {
  offerId,
  orderId: '0x' + 'ab'.repeat(32),
  sellerSteamId: '76561198000100001',
  buyerSteamId: '76561198000100002',
  assetIds: ['101', '205', '310'],
  buyer: '0x' + '1'.repeat(40),
  seller: '0x' + '2'.repeat(40),
  amount: 100_000_000,
  fundBy: 1700003600,
};
const bound = {
  orderId: terms.orderId,
  state: 1,
  boundAt: 1700000000,
  offerId,
  amount: 100_000_000,
  buyer: terms.buyer,
  seller: terms.seller,
};
const before = { terms, offerId, role: 'buyer', startedAt: 1699999999 };
const after = { ...before, tradeId: '753945252786850001', init: 1700000060, startedAt: 1700604860 };

test('two pending views must agree on the accounts, expiry and entire CS2 bundle', () => {
  const sent = fixture(before);
  const received = fixture({ ...before, role: 'seller' });
  const now = before.startedAt + 1;
  const verify = (other) => checkPair(offerId, sent, other, now);
  assert.equal(verify(received).items, 3);
  assert.throws(() => verify(sent), /Wrong perspective/);
  assert.throws(() => verify({ ...received, viewer: '76561198000100003' }), /Wrong partner/);
  assert.throws(() => verify(fixture({ ...before, role: 'seller', offerState: 7 })), /pending/);
  assert.throws(() => verify(fixture({ ...before, role: 'seller', startedAt: now })), /expiries/);
  const partial = fixture({ ...before, role: 'seller', terms: { ...terms, assetIds: ['101'] } });
  assert.throws(() => verify(partial), /item lists differ/);
  const expiry = received.offer.response.offer.expiration_time;
  assert.throws(() => checkPair(offerId, sent, received, expiry), /expired/);
});

test('buyer requests each original asset exactly once and gives nothing', () => {
  const draft = buyerDraft({ sellerSteamId: terms.sellerSteamId, assetIds: terms.assetIds });
  assert.equal(draft.partner, '76561198000100001');
  assert.ok(!('tradeoffermessage' in draft));
  assert.deepEqual(draft.json_tradeoffer.me.assets, []);
  assert.deepEqual(
    draft.json_tradeoffer.them.assets.map((x) => x.assetid),
    ['101', '205', '310'],
  );
  assert.equal(compareOrder(inspect(fixture(before)), terms), 'pending');
});

test('only the exact offer ID matches, regardless of optional message text', () => {
  const exact = '18446744073709551615';
  const quote = { ...terms, offerId: exact };
  for (const message of [undefined, '', 'thanks', '0x' + 'ef'.repeat(32)]) {
    const data = fixture({ ...before, offerId: exact });
    if (message !== undefined) data.offer.response.offer.message = message;
    const snapshot = inspect(data);
    assert.equal(compareOrder(snapshot, quote), 'pending');
    for (const wrong of [
      '18446744073709551614',
      '18446744073709551616',
      123,
      null,
      '0',
      undefined,
    ]) {
      assert.throws(() => compareOrder(snapshot, { ...quote, offerId: wrong }));
    }
  }
  const twin = fixture({ ...before, offerId: '9123456790' });
  twin.offer.response.offer.message = terms.orderId;
  assert.throws(() => compareOrder(inspect(twin), terms), /offer ID/);
});
for (const role of ['buyer', 'seller']) {
  test(
    role +
      ' can independently check the same accepted bundle, including missing=true on the historical offer',
    () => {
      const data = fixture({ ...after, role });
      const s = inspect(data);
      assert.equal(s.offer.tradeId, '753945252786850001');
      assert.deepEqual(s.offer.assetIds, ['101', '205', '310']);
      assert.equal(compareOrder(s, terms, bound), 'delivered');
      assert.equal(
        compareOrder(inspect(fixture({ ...after, role, reversed: true })), terms, bound),
        'reversed',
      );
    },
  );
}

for (const [label, patch] of [
  ['active item missing', (o) => (o.items_to_receive[0].missing = true)],
  ['omitted item', (o) => o.items_to_receive.pop()],
  ['duplicate asset', (o) => (o.items_to_receive[1] = o.items_to_receive[0])],
  ['unexpected buyer item', (o) => (o.items_to_give = [o.items_to_receive[0]])],
  ['wrong context', (o) => (o.items_to_receive[0].contextid = '16')],
  ['non-CS2 game', (o) => (o.items_to_receive[0].appid = 440)],
  ['multi-unit amount', (o) => (o.items_to_receive[0].amount = 2)],
  ['malformed opposite side', (o) => (o.items_to_give = null)],
  ['account mismatch', (o) => o.accountid_other++],
  ['creator mismatch', (o) => (o.is_our_offer = false)],
  ['awaiting mobile confirmation', (o) => (o.trade_offer_state = 9)],
  ['expired pending offer', (o) => (o.expiration_time = before.startedAt)],
  ['wrong offer ID', (o) => (o.tradeofferid = '11')],
]) {
  test('prepayment rejects ' + label, () => {
    const data = fixture(before);
    patch(data.offer.response.offer);
    assert.throws(() => compareOrder(inspect(data), terms));
  });
}

for (const [label, patch] of [
  ['other viewer', (d) => (d.viewer = '76561198000100003')],
  ['trade ID changed by one', (d) => (d.status.response.trades[0].tradeid = '753945252786850002')],
  ['rounded JS trade ID', (d) => (d.status.response.trades[0].tradeid = Number(after.tradeId))],
  ['different partner', (d) => (d.status.response.trades[0].steamid_other = '76561198000100003')],
  [
    'new asset ID substituted',
    (d) => (d.status.response.trades[0].assets_received[0].assetid = '121'),
  ],
  ['multiple status rows', (d) => d.status.response.trades.push(d.status.response.trades[0])],
  ['omitted status response', (d) => delete d.status],
  ['conflicting deadlines', (d) => d.offer.response.offer.settlement_date++],
  ['trade predates funding', (d) => (d.status.response.trades[0].time_init = 1699999999)],
  ['recipient changed', (_, b) => (b.seller = terms.buyer)],
  ['amount changed', (_, b) => b.amount--],
  ['different bound quote for the same offer', (_, b) => (b.orderId = '0x' + '45'.repeat(32))],
  ['different bound offer', (_, b) => (b.offerId = '232')],
  ['already closed', (_, b) => (b.state = 2)],
]) {
  test('settlement rejects ' + label, () => {
    const data = fixture(after),
      b = { ...bound };
    patch(data, b);
    assert.throws(() => compareOrder(inspect(data), terms, b));
  });
}
test('Steam settlement is inclusive, missing or unknown status cannot release', () => {
  assert.equal(
    compareOrder(inspect(fixture({ ...after, startedAt: after.startedAt - 1 })), terms, bound),
    'wait',
  );
  const data = fixture(after);
  const end = data.status.response.trades[0].time_init + 3600;
  data.offer.response.offer.settlement_date = end;
  data.status.response.trades[0].time_settlement = end;
  assert.equal(compareOrder(inspect({ ...data, startedAt: end - 1 }), terms, bound), 'wait');
  assert.equal(compareOrder(inspect({ ...data, startedAt: end }), terms, bound), 'delivered');
  delete data.status.response.trades[0].time_settlement;
  assert.equal(compareOrder(inspect(data), terms, bound), 'wait');
  data.status.response.trades[0].status = 99;
  assert.equal(compareOrder(inspect(data), terms, bound), 'wait');
});
test('only explicit supported terminal failures can produce a refund observation', () => {
  for (const state of [2, 5, 6, 7, 9, 10, 11, 99]) {
    const data = fixture({ ...before, startedAt: bound.boundAt + 1 });
    data.offer.response.offer.trade_offer_state = state;
    assert.equal(
      compareOrder(inspect(data), terms, bound),
      [5, 6, 7, 10].includes(state) ? 'failed' : 'wait',
    );
  }
});
test('an accepted Steam offer preserves all 18 distinct assets', () => {
  const assetIds = Array.from({ length: 18 }, (_, i) => String(101 + i));
  const data = fixture({ ...after, terms: { ...terms, assetIds } });
  const parsed = inspectOffer(terms.buyerSteamId, offerId, data.offer.response.offer);
  assert.deepEqual(parsed.assetIds, assetIds);
  assert.equal(parsed.tradeId, after.tradeId);
});

test('unpacked extension clears stale details and never labels a conflicting record as delivered', async () => {
  const browser = await openInspector(process.env.INLINE_EXTENSION_DIR);
  try {
    const data = fixture(after);
    const text = await browser.load(data);
    assert.match(text, /Other trader and 3 items/);
    assert.match(text, /Steam protection ended/);
    data.status.response.trades[0].assets_received.pop();
    const bad = await browser.load(data);
    assert.match(bad, /Check incomplete/);
    assert.ok(!bad.includes(after.tradeId));
    assert.match(await browser.load(fixture({ ...after, reversed: true })), /Trade reversed/);
    assert.match(await browser.load(fixture(before)), /Offer pending/);
  } finally {
    await browser.close();
  }
});
