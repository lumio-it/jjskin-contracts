import test from 'node:test';
import { expectedSale } from './orders.ts';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { concatHex, encodePacked, hashTypedData, keccak256, numberToHex, sha256 } from 'viem';
import {
  fundingCall,
  registrationCall,
  restoreOpening,
  selectObserver,
  settlementCall,
} from './client.ts';

const fixture = (name) =>
  JSON.parse(readFileSync(new URL('../../test/' + name + '.json', import.meta.url)));
const { a, b, funding, delivery, cancelled, reversal, protected: waiting } = fixture('tdx-vectors');
const { bootA, readA, readB } = fixture('tdx-headers');
// Keccak of complete calldata. Delivery is signed at the Steam settlement timestamp.
const calldata = {
  funding: '0x5dd1ab452a736ef5f9ed9432eb147937f4a20448cb6dfec47d5c1c242502ccb2',
  delivered: '0xf6038e737efc10d632caa08c10a3f4ee6b955c04befa264a52a911632949d3cc',
  failed: '0x1253e3383c313b4105b2aa4af6677edf6a3e4ff563e24385d160436f1cad461c',
  reversed: '0x9a1187f550503c8b07b4242222284862b5e24dc7375ecd902b11444691c14620',
  register: '0x1507800756ba33b21a88e9dcec7ade458eefb94db95da8b475c1aa50c16ed62c',
};
const deployment = {
  escrow: funding.opening.intent.escrow,
  registry: '0x81e25B6B96A95fE97bF5029ee89d6183520C0573',
  workload: '0x' + '88'.repeat(32),
  escrowCodeHash: keccak256('0x0102'),
  registryCodeHash: keccak256('0x0304'),
};
const guest = '0x32a7fcaadea43adb32e986ae541e345b120e4fad54bbeac959a460b9eda54148';
const boot = (observer, block, overrides = {}) => {
  const entry = [
    observer.cert,
    BigInt(block.timestamp - 24),
    BigInt(block.timestamp + 3600),
    false,
  ];
  const calls = {
    paymentToken: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    steamVerifier: deployment.registry,
    GUEST_ID: guest,
    WORKLOAD: deployment.workload,
    active: true,
    observers: entry,
    verify: true,
    ...overrides,
  };
  return {
    calls,
    call: async (request) => {
      calls.simulated = request;
      return {};
    },
    getChainId: async () => 1,
    getCode: async ({ address }) => (address === deployment.registry ? '0x0304' : '0x0102'),
    getBlock: async ({ blockTag }) => ({
      hash: block.hash,
      number: BigInt(block.n + (blockTag ? 1 : 0)),
      timestamp: BigInt(block.timestamp + (blockTag ? 12 : 0)),
    }),
    readContract: async ({ functionName, args }) => {
      if (['active', 'observers'].includes(functionName)) assert.equal(args[0], observer.signer);
      return calls[functionName];
    },
  };
};
test('recover the exact two-item funding statement from the private opening alone', async () => {
  const { order, statement } = restoreOpening(funding.opening, deployment, funding.opening.orderId);
  assert.deepEqual(order.assetIds.map(String), funding.assetIds);
  assert.equal(order.sellerSteamId.toString(), funding.sellerSteamId);
  assert.equal(order.buyerSteamId.toString(), funding.buyerSteamId);
  assert.equal(order.offerId.toString(), funding.offerId);
  const chain = boot(a, readA);
  const witness = await selectObserver(chain, deployment, a.signer, readA.header);
  assert.equal(witness.certificateSha256, a.cert);
  assert.equal(witness.expiresAt, readA.timestamp + 3600);
  assert.equal(witness.anchor.timestamp, readA.timestamp);
  assert.equal(
    await witness.proof(statement, funding.signature),
    concatHex([funding.signature, readA.header]),
  );
  const build = () =>
    fundingCall(chain, deployment, funding.opening.orderId, funding, '0x1234', witness);
  const call = await build();
  assert.equal(call.to, deployment.escrow);
  assert.equal(chain.calls.simulated.account, order.buyer);
  assert.equal(chain.calls.simulated.data, call.data);
  assert.equal(keccak256(call.data), calldata.funding);
  chain.call = async () => {
    throw Error('simulation failed');
  };
  await assert.rejects(build(), /simulation failed/);
  chain.calls.verify = false;
  await assert.rejects(witness.proof(statement, funding.signature), /rejected evidence/);
});
test('B signs terminal statements alone and A cannot substitute for B', async () => {
  const witness = await selectObserver(boot(b, readB), deployment, b.signer, readB.header);
  for (const result of [delivery, cancelled, reversal]) {
    const statement = hashTypedData({
      domain: {
        name: 'CS2 Steam Trade Escrow',
        version: '3',
        chainId: 1,
        verifyingContract: deployment.escrow,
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
      message: { ...result.evidence, orderId: result.orderId },
    });
    assert.equal(
      await witness.proof(statement, result.signature),
      concatHex([result.signature, readB.header]),
    );
    const { order } = restoreOpening(funding.opening, deployment, result.orderId);
    const state = [
      order.seller,
      order.amount,
      order.buyer,
      1,
      BigInt(readA.timestamp + 12),
      order.offerId,
    ];
    const chain = boot(b, readB, { hashEvidence: statement, escrows: state });
    const build = (r) =>
      settlementCall(chain, deployment, funding.opening, result.orderId, r, witness);
    const call = await build(result);
    assert.equal(call.to, deployment.escrow);
    assert.equal(keccak256(call.data), calldata[result.outcome]);
    await assert.rejects(build(waiting));
    state[3] = 2;
    await assert.rejects(build(result), /not funded/);
    await assert.rejects(witness.proof(statement, funding.signature), /Wrong observer/);
    await assert.rejects(witness.proof(statement, waiting.signature), /Invalid signature/);
  }
});
test('substituting an asset, Steam account, nonce, contract or registry cannot restore the original', () => {
  for (const changes of [
    { buyerSteamId: '99' },
    { sellerSteamId: '123' },
    { assetIds: ['19', '22'] },
    { assetIds: ['21', '19'] },
    { assetIds: ['19', '19'] },
    { intent: { ...funding.opening.intent, challenge: 'ab'.repeat(32) } },
    { outcome: 'delivery' },
  ]) {
    assert.throws(() =>
      restoreOpening({ ...funding.opening, ...changes }, deployment, funding.opening.orderId),
    );
  }
  for (const field of ['registry', 'escrow']) {
    assert.throws(() =>
      restoreOpening(
        funding.opening,
        { ...deployment, [field]: b.signer },
        funding.opening.orderId,
      ),
    );
  }
});
test('reject unqualified nodes before disclosing an opening', async () => {
  const select = (chain) => selectObserver(chain, deployment, b.signer, readB.header);
  for (const fields of [
    { GUEST_ID: bootA.hash },
    { WORKLOAD: readA.hash },
    { paymentToken: b.signer },
    { steamVerifier: a.signer },
    { active: false },
    { observers: [b.cert, 1n, 2n, false] },
    { observers: [b.cert, 1n, 2_000_000_000n, true] },
    { observers: [b.cert, BigInt(readB.timestamp + 1), 2_000_000_000n, false] },
  ]) {
    await assert.rejects(select(boot(b, readB, fields)), /Unqualified/);
  }
  await assert.rejects(select({ ...boot(b, readB), getCode: async () => '0x' }), /Unqualified/);
  await assert.rejects(select({ ...boot(b, readB), getChainId: async () => 23295 }), /Wrong chain/);
  await assert.rejects(select(boot(b, readA)), /noncanonical/);
});
test('observer qualification reads one block, then checks the proof against current state', async () => {
  const chain = boot(a, readA);
  const reads = [];
  const track = (read) => (request) => {
    reads.push(request.blockNumber);
    return read(request);
  };
  const observer = await selectObserver(
    { ...chain, getCode: track(chain.getCode), readContract: track(chain.readContract) },
    deployment,
    a.signer,
    readA.header,
  );
  assert.deepEqual(reads, Array(8).fill(BigInt(readA.n + 1)));
  const { statement } = restoreOpening(funding.opening, deployment, funding.opening.orderId);
  chain.calls.verify = false;
  await assert.rejects(observer.proof(statement, funding.signature), /rejected evidence/);
  assert.equal(reads.length, 9);
  assert.equal(reads.at(-1), undefined);
});

test('registration matches the independent Rust journal and refuses a substituted certificate', () => {
  const identity = sha256(
    encodePacked(
      ['string', 'uint256', 'address', 'address', 'bytes32'],
      ['JJSKIN/TDX/register/v1', 1n, deployment.registry, a.signer, a.cert],
    ),
  );
  const journal = concatHex([
    deployment.workload,
    identity,
    bootA.hash,
    numberToHex(bootA.timestamp, { size: 8 }),
  ]);
  assert.equal(sha256(journal), a.journalDigest);
  const seal = '0xe71e6620' + '00'.repeat(256);
  const call = registrationCall(deployment, a.signer, a.cert, bootA.header, journal, seal);
  assert.equal(call.to, deployment.registry);
  assert.equal(keccak256(call.data), calldata.register);
  assert.throws(() => registrationCall(deployment, a.signer, b.cert, bootA.header, journal, seal));
  assert.throws(() =>
    registrationCall(deployment, a.signer, a.cert, bootA.header, journal, '0x00'),
  );
});

test('the bridge checks the exact on-chain certificate before writing a private opening', async (t) => {
  const { createServer } = await import('node:tls');
  const { createHash, X509Certificate } = await import('node:crypto');
  const { execFileSync } = await import('node:child_process');
  const { once } = await import('node:events');
  const { openObservation } = await import('./transport.mjs');
  // Loopback only, fresh TLS material in process memory.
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
  const key = pem.replace(cert, '');
  const digest = '0x' + createHash('sha256').update(new X509Certificate(cert).raw).digest('hex');
  const writes = [];
  const server = createServer({ key, cert }, (socket) => {
    socket.on('error', () => {});
    socket.write(Buffer.alloc(32, 0x91));
    socket.on('data', (msg) => {
      writes.push(msg);
      socket.end(Buffer.from([0, 0, 0, 2, 123, 125]));
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const endpoint = { signer: b.signer, host: '127.0.0.1', port: server.address().port };
  const action = { settle: funding.opening };
  const chain = boot(b, readB);
  const start = () => openObservation(chain, deployment, endpoint, readB.header, action);
  await assert.rejects(start(), /certificate mismatch/);
  assert.equal(writes.length, 0);
  chain.calls.observers[0] = digest;
  const stream = await start();
  try {
    assert.deepEqual(await stream.receipt(), {});
    const payload = Buffer.concat(writes);
    assert.equal(payload.readUInt16BE(), payload.length - 2);
    const message = JSON.parse(payload.subarray(2));
    assert.deepEqual(message.action, action);
    assert.equal(message.anchor.timestamp, readB.timestamp);
    assert.equal('0x' + Buffer.from(message.anchor.hash).toString('hex'), readB.hash);
  } finally {
    stream.close();
  }
});

test('order amount is canonical uint96 and part of the recovered order identity', () => {
  const { intent, assetIds, sellerSteamId, buyerSteamId } = funding.opening;
  const sale = (units) =>
    expectedSale(
      { intent: { ...intent, units }, assetIds, sellerSteamId, buyerSteamId },
      deployment,
    );
  assert.equal(
    hashTypedData(sale('12345678')),
    '0xf860ed10ee7bbe60b670bf99e05c44b4b25409cebdc60ad76cf31ef3363373e7',
  );
  assert.equal(
    hashTypedData(sale(String(2n ** 96n - 1n))),
    '0xa84002af7904036532be9140389fab8ccc51b34c040d3da1a0df504b7d3f746c',
  );
  for (const n of [1n, 12345678n, 2n ** 96n - 1n]) {
    assert.equal(sale(String(n)).message.amount, n);
    assert.notEqual(hashTypedData(sale(String(n))), funding.opening.orderId);
  }
  for (const invalid of [undefined, '0', 1, '00', '1.0', String(2n ** 96n)])
    assert.throws(() => sale(invalid));
  const changed = { ...funding.opening, intent: { ...intent, units: '1000001' } };
  assert.throws(() => restoreOpening(changed, deployment, funding.opening.orderId));
});
