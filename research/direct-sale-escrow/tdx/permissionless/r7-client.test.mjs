// Read-only R7 validation against signatures produced by the Rust tests.
// The Anvil rehearsal independently exercises these reads against Solidity.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { concatHex, hashTypedData, hexToBytes, keccak256, zeroHash } from 'viem';
import { circleUSDC } from '../../extension/domain/ethereum.ts';
import { verifierVersion } from '../../extension/infrastructure/verifier-policy.ts';
import { restoreOpening } from './orders.ts';
import { selectR7Observer, r7FundingCall, r7SettlementCall, reviewMigration } from './r7-client.ts';
import { openR7Observation } from './transport.mjs';
import { fixtureObserver, fixtureWorker } from './observer-fixture.mjs';

const fixture = (name) =>
  JSON.parse(readFileSync(new URL('../../test/' + name + '.json', import.meta.url)));
const { a, b } = fixture('tdx-vectors');
const { readA, readB } = fixture('tdx-headers');
const { funding, ...results } = fixture('r7-vectors').r7;
const { opening } = funding;
const { orderId, intent, assetIds, buyerSteamId, sellerSteamId } = opening;
const pending = { orderId, terms: { intent, assetIds, buyerSteamId, sellerSteamId } };
const settlement = { orderId, opening };
const release = {
  escrow: intent.escrow,
  registry: '0x81e25B6B96A95fE97bF5029ee89d6183520C0573',
  guestId: '0x' + '11'.repeat(32),
  workload: '0x' + '88'.repeat(32),
  escrowCodeHash: keccak256('0x0102'),
  registryCodeHash: keccak256('0x0304'),
};
const next = { ...release, guestId: '0x' + '22'.repeat(32) };
const A = verifierVersion(release);
const B = verifierVersion(next);
const { order, statement } = restoreOpening(opening, release, orderId);
const first = { signer: a.signer, header: readA.header };
const replacement = { signer: b.signer, header: readB.header };

function snapshot(node, block, pin = release, epoch = 0n) {
  const time = BigInt(block.timestamp);
  const version = verifierVersion(pin);
  const reads = {
    paymentToken: circleUSDC,
    steamVerifier: release.registry,
    versions: [pin.guestId, pin.workload],
    active: true,
    observers: [node.cert, time - 24n, time + 3600n],
    policies: [version, epoch, epoch === 0n ? 0n : time - 12n],
    escrows: [
      order.seller,
      order.amount,
      order.buyer,
      1,
      BigInt(readA.timestamp + 12),
      order.offerId,
    ],
    verify: true,
  };
  return {
    reads,
    call: async ({ account }) => assert.equal(account, order.buyer),
    getChainId: async () => 1,
    getCode: async ({ address }) => (address === pin.registry ? '0x0304' : '0x0102'),
    getBlock: async ({ blockNumber }) => ({
      hash: block.hash,
      number: BigInt(block.n) + (blockNumber === undefined ? 1n : 0n),
      timestamp: time + (blockNumber === undefined ? 12n : 0n),
    }),
    readContract: async ({ functionName, args }) => {
      if (['active', 'observers'].includes(functionName))
        assert.deepEqual(args, [version, node.signer]);
      if (functionName === 'verify') assert.deepEqual(args.slice(0, 2), [version, epoch]);
      if (['escrows', 'policies'].includes(functionName)) assert.deepEqual(args, [orderId]);
      assert.ok(Object.hasOwn(reads, functionName));
      return reads[functionName];
    },
  };
}
function evidenceDigest(evidence) {
  return hashTypedData({
    domain: {
      name: 'CS2 Steam Trade Escrow',
      version: '3',
      chainId: 1,
      verifyingContract: release.escrow,
    },
    primaryType: 'SteamEvidence',
    types: {
      SteamEvidence: [
        { name: 'orderId', type: 'bytes32' },
        ...[
          'offerId',
          'tradeId',
          'tradeStartedAt',
          'requestStartedAt',
          'observedAt',
          'protectionEndsAt',
        ].map((name) => ({ name, type: 'uint64' })),
        { name: 'outcome', type: 'uint8' },
      ],
    },
    message: { ...evidence, orderId },
  });
}

test('R7 verifies the opening and six Steam outcomes under each of three pins', async () => {
  const chain = snapshot(a, readA);
  const observer = await selectR7Observer(chain, release, first, pending);
  assert.equal(
    await observer.proof(statement, funding.signature),
    concatHex([funding.signature, readA.header]),
  );
  await r7FundingCall(chain, release, orderId, funding, '0x', observer);
  await assert.rejects(
    r7FundingCall(chain, release, zeroHash, funding, '0x', observer),
    /Order mismatch/,
  );
  for (const [pin, epoch, label] of [
    [release, 0n, 'initial'],
    [next, 1n, 'changed'],
    [release, 2n, 'returned'],
  ]) {
    const rpc = snapshot(b, readB, pin, epoch);
    const current = await selectR7Observer(rpc, pin, replacement, settlement);
    assert.equal(current.anchor.policy.epoch, Number(epoch));
    for (const vector of Object.values(results)) {
      const sig = vector[label];
      assert.equal(
        await current.proof(evidenceDigest(vector.evidence), sig),
        concatHex([sig, readB.header]),
      );
    }
    if (epoch === 2n)
      await assert.rejects(
        current.proof(evidenceDigest(results.delivery.evidence), results.delivery.initial),
        /Wrong observer/,
      );
    rpc.reads.policies = [B, epoch + 1n, BigInt(readB.timestamp)];
    await assert.rejects(
      current.proof(evidenceDigest(results.delivery.evidence), results.delivery[label]),
      /policy/i,
    );
  }
});
test('R7 rejects observation handles for another order or release before encoding settlement', async () => {
  const chain = snapshot(b, readB);
  const current = await selectR7Observer(chain, release, replacement, settlement);
  await assert.rejects(r7SettlementCall(chain, next, settlement, {}, current), /policy mismatch/);
  await assert.rejects(
    r7SettlementCall(chain, release, { ...settlement, orderId: zeroHash }, {}, current),
    /Order mismatch/,
  );
  chain.reads.verify = false;
  await assert.rejects(
    current.proof(evidenceDigest(results.delivery.evidence), results.delivery.initial),
    /Registry rejected/,
  );
});

test('R7 checks the local release, canonical chain, active certificate and order before observation', async () => {
  const chain = snapshot(b, readB);
  const select = (overrides = {}, rpc = chain, request = settlement) =>
    selectR7Observer(rpc, { ...release, ...overrides }, replacement, request);
  await assert.rejects(select({ registryCodeHash: zeroHash }), /deployment/i);
  await assert.rejects(select({}, { ...chain, getChainId: async () => 5 }), /chain/i);
  await assert.rejects(select({}, chain, { ...settlement, orderId: zeroHash }), /Order mismatch/);
  await assert.rejects(select({}, chain, { ...pending, orderId: zeroHash }), /Order mismatch/);
  await assert.rejects(
    select(
      {},
      {
        ...chain,
        getBlock: async ({ blockNumber }) => ({
          ...(await chain.getBlock({ blockNumber })),
          timestamp: BigInt(readB.timestamp) + (blockNumber === undefined ? 301n : 0n),
        }),
      },
    ),
    /anchor/i,
  );
  for (const [name, bad] of Object.entries({
    paymentToken: release.escrow,
    steamVerifier: release.escrow,
    versions: [next.guestId, next.workload],
    active: false,
    observers: [zeroHash, 1n, BigInt(readB.timestamp + 600)],
    policies: [B, 0n, 0n],
    escrows: [order.seller, order.amount, order.buyer, 2, 1n, order.offerId],
  })) {
    const original = chain.reads[name];
    chain.reads[name] = bad;
    await assert.rejects(select(), /deployment|observer|policy|funded/i);
    chain.reads[name] = original;
  }
  chain.reads.policies = [A, 2n, BigInt(readB.timestamp)];
  await assert.rejects(select(), /policy/i);
  chain.reads.policies = [A, 2n ** 53n, 1n];
  await assert.rejects(select(), /epoch/i);
});
test('R7 migration reads the funded order, checks the independent target and requires an active node', async () => {
  const chain = snapshot(b, readB, next);
  chain.reads.policies = [A, 0n, 0n];
  const deadline = BigInt(readB.timestamp) + 100n;
  const review = (until = deadline) => reviewMigration(chain, next, b.signer, settlement, until);
  assert.deepEqual((await review()).message, {
    orderId,
    fromVersion: A,
    toVersion: B,
    epoch: 0n,
    deadline,
  });
  await assert.rejects(review(1n), /deadline/i);
  chain.reads.active = false;
  await assert.rejects(review(), /observer/i);
});
test('R7 forwards the policy to the enrolled TLS endpoint before the first worker frame', async (t) => {
  const peer = await fixtureObserver(t);
  const chain = snapshot(a, readA);
  const open = () => openR7Observation(chain, release, { ...peer.endpoint, ...first }, pending);
  // The fixture rejects even one request byte before we queue the expected order.
  await assert.rejects(open(), /certificate mismatch/);
  chain.reads.observers[0] = peer.cert;
  peer.expect(
    {
      hash: Array.from(hexToBytes(readA.hash)),
      timestamp: readA.timestamp,
      policy: { version: Array.from(hexToBytes(A)), epoch: 0 },
    },
    { pending: intent },
    funding,
    2,
  );
  const channel = await open();
  const { offer } = intent;
  const work = fixtureWorker({ role: 'buyer', offer }, { role: 'seller', offer });
  try {
    for (const role of ['buyer', 'seller']) await work({ role, offer, forward: channel.forward });
    const receipt = await channel.receipt();
    assert.deepEqual(receipt, funding);
    assert.equal(
      await channel.proof(statement, receipt.signature),
      concatHex([receipt.signature, readA.header]),
    );
  } finally {
    channel.close();
  }
});
