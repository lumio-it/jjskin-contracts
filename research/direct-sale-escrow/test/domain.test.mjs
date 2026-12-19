import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { isCurrentReview, maySubmit } from '../extension/domain/checkout.ts';
import { signAndPublish } from '../extension/application/sign-price.ts';
import { EventEmitter } from 'node:events';
import { discussionRoom, isId, routeOffer, sameRoom } from '../extension/domain/offer.ts';
import { priceAction, canRequestCheckout } from '../extension/domain/discussion.ts';
import {
  circleUSDC,
  ethereumDeployment,
  matchesDeployment,
  matchesPinnedOrder,
  pinnedReceipt,
} from '../extension/domain/ethereum.ts';
import { parseTradePage } from '../extension/domain/trade-page.ts';
import { totalCents } from '../extension/domain/pricing.ts';
import { decideReview } from '../extension/application/review.ts';
import { ensureHistory, prepareProposal } from '../extension/application/negotiate.ts';
import { requestSchema, reviewSchema } from '../extension/infrastructure/schemas.ts';
import { isTabUpdate } from '../extension/infrastructure/tab-update.ts';
import { connectAccount } from '../extension/infrastructure/provider.ts';

const buyer = '76561197960265729';
const seller = '76561197960265730';
const item = 'classinfo/730/21/0';
const participants = { buyer, seller, viewer: buyer };
const offer = { id: '543', sent: true, items: { give: 0, receive: 1 } };
const room = discussionRoom(offer, participants, [item]);
const address = '0x' + '11'.repeat(20);
const other = '0x' + '22'.repeat(20);
const digest = '0x' + '11'.repeat(32);

test('domain and application have no browser or UI dependencies', async () => {
  for (const layer of ['domain', 'application']) {
    const dir = new URL('../extension/' + layer + '/', import.meta.url);
    const files = await readdir(dir);
    assert.ok(files.length > 0);
    for (const file of files) {
      const source = await readFile(new URL(file, dir), 'utf8');
      assert.doesNotMatch(source, /\b(?:chrome|document|window|navigator)\s*\.|\bfetch\s*\(/, file);
      for (const [, path] of source.matchAll(/(?:from\s*|import\s*\(?\s*)['"]([^'"]+)['"]/g)) {
        if (layer === 'domain') assert.match(path, /^\.\/[\w-]+\.ts$/, file);
        else assert.doesNotMatch(path, /\/(?:ui|entrypoints|infrastructure)\//, file);
      }
    }
  }
});
test('IDs retain precision at the uint64 boundary and routes only accept Steam offer pages', () => {
  assert.equal(isId('18446744073709551615'), true);
  for (const id of ['18446744073709551616', '001', 0, 42, '-2']) assert.equal(isId(id), false);
  assert.deepEqual(parseTradePage('https://steamcommunity.com/my/tradeoffers/sent/'), {
    kind: 'list',
    role: 'buyer',
  });
  assert.deepEqual(parseTradePage('https://steamcommunity.com/id/name/tradeoffers/'), {
    kind: 'list',
    role: 'seller',
  });
  for (const page of [
    'invalid',
    'https://steamcommunity.com.invalid/tradeoffer/1/',
    'https://steamcommunity.com/tradeoffer/01/',
    'https://steamcommunity.com/tradeoffer/1/history',
  ])
    assert.equal(parseTradePage(page), undefined);
});
test('buyer and seller derive the same room, preserving quantities and ignoring property order', () => {
  const classes = Object.freeze([item, 'classinfo/730/11/0', item]);
  const sent = discussionRoom({ ...offer, items: { give: 0, receive: 3 } }, participants, classes);
  const received = discussionRoom(
    { ...offer, sent: false, items: { give: 3, receive: 0 } },
    { ...participants, viewer: seller },
    [...classes].reverse(),
  );
  assert.deepEqual(sent, received);
  assert.deepEqual(sent.items, ['classinfo/730/11/0', item, item]);
  assert.ok(sameRoom(sent, { items: received.items, buyer, seller, offer: offer.id }));
  assert.equal(sameRoom(sent, room), false);
  assert.equal(sameRoom(room, { ...room, offer: '544' }), false);
  assert.equal(discussionRoom(offer, { ...participants, viewer: seller }, [item]), undefined);
  assert.equal(discussionRoom(offer, participants, [null]), undefined);
  assert.equal(
    discussionRoom({ ...offer, items: { give: 1, receive: 1 } }, participants, [item]),
    undefined,
  );
});
test('only a matching marketplace record owns an offer, unavailable or contradictory lookups block discussion', () => {
  const found = {
    status: 'found',
    source: 'direct',
    offerId: offer.id,
    role: 'buyer',
    sent: true,
    count: 1,
    state: 'TRADE_SENT',
  };
  assert.equal(routeOffer(offer, found, room).kind, 'marketplace');
  for (const change of [
    { count: 2 },
    { sent: null },
    { sent: false },
    { role: 'seller' },
    { offerId: '544' },
  ]) {
    assert.deepEqual(routeOffer(offer, { ...found, ...change }, room), {
      kind: 'blocked',
      reason: 'mismatch',
    });
  }
  for (const status of ['wrong-account', 'unavailable'])
    assert.equal(routeOffer(offer, { status }, room).kind, 'blocked');
  for (const status of ['signin', 'unknown']) {
    assert.equal(routeOffer(offer, { status }, room).kind, 'discuss');
    assert.equal(routeOffer(offer, { status }).kind, 'blocked');
  }
});
test('a partial or overflowing reference total is never a quoted price', () => {
  assert.equal(totalCents([{ cents: 10 }, { cents: 20 }]), 30);
  for (const other of [null, undefined, { cents: 1.2 }, { cents: Number.MAX_SAFE_INTEGER }])
    assert.equal(totalCents([{ cents: 1 }, other]), null);
});
test('signed price proposals preserve micro-units and chain counters to the accepted history', () => {
  const first = {
    role: 'buyer',
    wallet: address,
    action: 'offer',
    price: '7.310001',
    now: 1000,
    nonce: digest,
  };
  const entry = prepareProposal({ room, log: [] }, first);
  assert.equal(entry.units, '7310001');
  assert.throws(
    () => prepareProposal({ room, log: [] }, { ...first, price: '7.3100001' }),
    /Amount/,
  );
  const history = { room, log: [entry] };
  const counter = {
    ...first,
    role: 'seller',
    wallet: other,
    action: 'counter',
    now: 1010,
    nonce: '0x' + '22'.repeat(32),
  };
  assert.throws(() => prepareProposal(history, counter), /Same price/);
  const second = prepareProposal(history, { ...counter, price: '8.25' });
  assert.equal(second.units, '8250000');
  assert.equal(second.expiresAt, entry.expiresAt);
  assert.notEqual(second.previous, entry.previous);
  ensureHistory(history, [entry, second]);
  assert.throws(() => ensureHistory(history, []), { status: 409 });
  assert.throws(() => ensureHistory(history, [{ ...entry, units: '6000000' }]), { status: 409 });
});
test('signers stay distinct and a signed price does not enable a mainnet deposit', () => {
  const log = [{ role: 'buyer', wallet: address }];
  assert.equal(priceAction(log, 'buyer', other), 'reconnect');
  assert.equal(priceAction(log, 'seller', address), 'same-wallet');
  assert.equal(priceAction(log, 'seller', null), 'connect');
  assert.equal(priceAction(log, 'seller', other), 'sign');
  const agreed = { action: 'agree', units: '1000000' };
  assert.ok(canRequestCheckout(room, agreed));
  assert.ok(!canRequestCheckout({ ...room, items: [item, item] }, agreed));
  assert.ok(!canRequestCheckout(room, { ...agreed, action: 'offer' }));
  assert.equal(ethereumDeployment, null);
  const order = { chainId: 1, stage: 'quote', role: 'buyer', id: offer.id, digest };
  assert.equal(decideReview({ order, expires: 200, checkout: {} }, 100), null);
});
test('only an exact pinned receipt survives expiry, never authorization to pay', () => {
  const pins = {
    escrow: '0x' + '33'.repeat(20),
    signer: '0x' + '44'.repeat(20),
    verifier: '0x' + '55'.repeat(20),
    escrowCodeHash: '0x' + '66'.repeat(32),
    verifierCodeHash: '0x' + '77'.repeat(32),
    orderId: digest,
    validUntil: Date.now() - 1000,
  };
  const view = {
    chainId: 1,
    buyer: address,
    seller: other,
    amount: '1.00',
    contract: pins.escrow,
    token: circleUSDC,
    digest,
  };
  assert.equal(pinnedReceipt(digest), false);
  assert.equal(pinnedReceipt(digest, pins), true);
  assert.equal(matchesDeployment(view, pins), false);
  assert.equal(matchesPinnedOrder(view, pins), true);
  assert.equal(matchesDeployment(view, { ...pins, validUntil: Date.now() + 60000 }), true);
  for (const patch of [
    { chainId: 23295 },
    { digest: pins.escrowCodeHash },
    { contract: other },
    { buyer: pins.signer },
    { token: pins.verifier },
    { amount: '0.99' },
  ]) {
    assert.equal(matchesPinnedOrder({ ...view, ...patch }, pins), false);
  }
  for (const patch of [
    { validUntil: 0 },
    { validUntil: NaN },
    { verifier: pins.escrow },
    { signer: circleUSDC },
    { orderId: pins.escrowCodeHash },
    { escrowCodeHash: '' },
  ]) {
    assert.equal(pinnedReceipt(digest, { ...pins, ...patch }), false);
  }
});
test('a local review rejects expired, conflicting and already consumed confirmations', () => {
  const command = {
    stage: 'approve',
    orderId: digest,
    id: '543',
    chainId: 31337,
    contract: address,
    token: other,
    units: '1000000',
  };
  const record = { order: { ...command, digest }, expires: 200 };
  assert.deepEqual(decideReview(record, 100, command), { kind: 'confirm', command });
  assert.equal(decideReview(record, 200, command), null);
  assert.equal(decideReview(record, 100, { ...command, units: '1' }), null);
  assert.equal(decideReview({ ...record, confirmed: command }, 100, command), null);
});
test('worker and tab boundaries reject malformed shapes and unrelated commands', () => {
  assert.ok(requestSchema.safeParse({ type: 'discuss', room }).success);
  assert.ok(isTabUpdate({ type: 'discussion-items', room }));
  for (const change of [
    { buyer: seller },
    { items: [null] },
    { items: Array(65).fill(item) },
    { items: ['classinfo/440/21/0'] },
    { extra: 1 },
  ]) {
    assert.ok(!requestSchema.safeParse({ type: 'discuss', room: { ...room, ...change } }).success);
    assert.ok(!isTabUpdate({ type: 'discussion-items', room: { ...room, ...change } }));
  }
  assert.ok(!requestSchema.safeParse({ type: 'review', tabId: 1 }).success);
  assert.ok(
    !requestSchema.safeParse({ type: 'listings', id: '12', seller, assets: ['1', '1'] }).success,
  );
  assert.ok(!isTabUpdate({ type: 'receipt-updated', digest: 'oops' }));
  assert.ok(!isTabUpdate({ type: 'discussion-updated', price: '1' }));
  assert.ok(!reviewSchema.safeParse({ order: { chainId: 1 }, expires: 200 }).success);
});
test('provider disconnects, cancellations and malformed replies clean up the listener', async () => {
  for (const mode of ['connect', 'cancel', 'disconnect', 'empty']) {
    const source = new EventEmitter();
    source.request = async ({ method }) => {
      assert.equal(method, 'eth_requestAccounts');
      if (mode === 'cancel') throw Object.assign(Error('cancel'), { code: 4001 });
      if (mode === 'disconnect') {
        source.emit('disconnect');
        return new Promise(() => {});
      }
      return mode === 'empty' ? [] : [address];
    };
    const result = connectAccount(source, Error('Wallet'));
    if (mode === 'connect') assert.equal(await result, address);
    else await assert.rejects(result, mode === 'cancel' ? { code: 4001 } : /Wallet/);
    assert.equal(source.listenerCount('disconnect'), 0);
  }
});

test('a wallet prompt opens only for the unchanged proposal and an invalid signature cannot publish', async () => {
  const command = {
    role: 'buyer',
    wallet: address,
    action: 'offer',
    price: '8.25',
    now: Math.floor(Date.now() / 1000),
    nonce: digest,
  };
  const history = { room, log: [] };
  const entry = prepareProposal(history, command);
  const calls = [];
  const exchange = {
    async read() {
      calls.push('read');
      return [entry];
    },
    async sign() {
      calls.push('sign');
      return 'invalid';
    },
    async publish() {
      calls.push('publish');
      return [];
    },
  };
  await assert.rejects(signAndPublish(history, entry, exchange), { status: 409 });
  assert.deepEqual(calls, ['read']);
  await assert.rejects(
    signAndPublish(history, entry, { ...exchange, read: async () => [] }),
    /Invalid negotiation/,
  );
  assert.deepEqual(calls, ['read', 'sign']);
});

test('all wallet actions require a current review and a deposit cannot be submitted twice', () => {
  const order = { id: offer.id, digest, stage: 'quote', role: 'buyer', chainId: 23295 };
  const review = { order, expires: 200, checkout: {} };
  assert.ok(isCurrentReview(review, review, 100));
  assert.ok(!isCurrentReview(review, undefined, 100));
  assert.ok(!isCurrentReview(review, review, 200));
  for (const change of [
    { id: '9' },
    { chainId: 1 },
    { role: 'seller' },
    { stage: 'funded' },
    { digest: 'other' },
  ]) {
    assert.ok(!isCurrentReview(review, { ...review, order: { ...order, ...change } }, 100));
  }
  assert.ok(maySubmit('approve'));
  assert.ok(!maySubmit('approve', { stage: 'approve' }));
  assert.ok(maySubmit('fund', { stage: 'approve' }));
  assert.ok(!maySubmit('fund', { stage: 'fund' }));
  assert.ok(!maySubmit('approve', { stage: 'fund' }));
});
