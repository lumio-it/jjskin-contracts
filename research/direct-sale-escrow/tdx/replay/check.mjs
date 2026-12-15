// Read-only replay. No wallet, Steam login, prover, or running ROFL machine.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import {
  concat,
  decodeFunctionData,
  decodeFunctionResult,
  encodeFunctionData,
  getAddress,
  hashTypedData,
  keccak256,
  numberToHex,
  parseAbi,
  parseEventLogs,
  recoverTransactionAddress,
  serializeTransaction,
  toFunctionSelector,
  verifyTypedData,
  zeroAddress,
} from 'viem';

const mode = process.argv[2];
assert.ok(
  process.argv.length === 2 ||
    (process.argv.length === 3 && ['--restart', '--recovery'].includes(mode)),
);
const restart = mode === '--restart' || mode === '--recovery';
const directory = new URL(
  restart ? '../evidence/2026-12-14-restart/' : '../evidence/2026-12-14-pair/',
  import.meta.url,
);
const archive = (name) => JSON.parse(readFileSync(new URL(name + '.json', directory), 'utf8'));
const report = archive('sapphire');
const registration = archive(restart ? 'before/registration' : 'registration');
const pins = archive(restart ? 'before/probe' : 'probe');
const chainId = 23295;
assert.equal(registration.hash, pins.registrationTx);
assert.equal(report.chainId, chainId);
assert.equal(registration.body.metadata['net.oasis.app.verifier'], report.signer);
assert.equal(registration.body.metadata['net.oasis.app.probe'], pins.marker);
assert.equal(report.amount, 1000000);
assert.equal(report.decimals, 6);
assert.equal(report.tokenSymbol, 'fUSDC');
assert.equal(report.settlement, 'mutual refund');
assert.equal(report.steam.state, 'pending');
if (restart) {
  const after = archive('after/registration');
  assert.equal(after.hash, archive('after/probe').registrationTx);
  assert.equal(after.body.app, registration.body.app);
  assert.equal(after.body.metadata['net.oasis.app.verifier'], report.signer);
  assert.equal(after.body.metadata['net.oasis.app.probe'], pins.marker);
  const command = archive('restart');
  assert.ok(registration.round < report.actions[2].block);
  assert.ok(report.actions[2].block < command.round && command.round < after.round);
  assert.ok(after.round < report.actions[3].block);
}

const abi = parseAbi([
  'struct Order { address seller; address buyer; uint64 sellerSteamId; uint64 buyerSteamId; uint64 offerId; uint64[] assetIds; uint96 amount; bytes32 nonce; uint64 fundBy; }',
  'function fundAndBind(Order order,bytes sellerSignature,uint64 requestStartedAt,uint64 observedAt,bytes proof)',
  'function resolveByAgreement(bytes32 orderId,bool release,bytes sellerSignature,bytes buyerSignature)',
  'function approve(address spender,uint256 amount)',
  'function signer() view returns (address)',
  'function steamVerifier() view returns (address)',
  'function paymentToken() view returns (address)',
  'function decimals() view returns (uint8)',
  'function symbol() view returns (string)',
  'function totalSupply() view returns (uint256)',
  'function allowance(address owner,address spender) view returns (uint256)',
  'function balanceOf(address owner) view returns (uint256)',
  'function escrows(bytes32 orderId) view returns (address,uint96,address,uint8,uint64,uint64)',
  'event Transfer(address indexed from,address indexed to,uint256 value)',
  'event Approval(address indexed owner,address indexed spender,uint256 value)',
  'event FundedAndBound(bytes32 indexed orderId,address indexed seller,address indexed buyer,uint96 amount,uint64 offerId)',
  'event Resolved(bytes32 indexed orderId,uint8 state,uint64 indexed tradeId)',
]);

function batch(calls, expectedRevert) {
  const request = calls.map(([method, ...params], id) => ({ id, method, params, jsonrpc: '2.0' }));
  const response = JSON.parse(
    execFileSync(
      'curl',
      [
        '-qfsS',
        '--max-time',
        '30',
        '--retry',
        '2',
        '-H',
        'Content-Type: application/json',
        '--data-binary',
        '@-',
        'https://testnet.sapphire.oasis.io',
      ],
      { input: JSON.stringify(request), encoding: 'utf8' },
    ),
  );
  assert.equal(response.length, calls.length);
  return response
    .sort((a, b) => a.id - b.id)
    .map(({ result, error, id }, i) => {
      assert.equal(id, i);
      if (expectedRevert) {
        assert.equal(calls[i][0], 'eth_call');
        assert.equal(result, undefined);
        assert.equal(error?.code, 3, 'Expected an EVM revert');
        assert.equal(error.data, toFunctionSelector(expectedRevert));
        return error.data;
      }
      assert.ok(!error && result != null, 'Sapphire RPC lookup failed for ' + calls[i][0]);
      return result;
    });
}
const { token, escrow, verifier, buyer, seller, orderId, signer } = report;
const amount = 1000000n;
const domain = { name: 'CS2 Steam Trade Escrow', version: '3', chainId, verifyingContract: escrow };
const orderFields = abi
  .find((i) => i.name === 'fundAndBind')
  .inputs[0].components.map(({ name, type }) => ({ name, type }));
const types = {
  Order: orderFields,
  PendingOffer: [
    ['orderId', 'bytes32'],
    ['offerId', 'uint64'],
    ['sellerSteamId', 'uint64'],
    ['buyerSteamId', 'uint64'],
    ['sellerItemsHash', 'bytes32'],
    ['buyerItemsHash', 'bytes32'],
    ['requestStartedAt', 'uint64'],
    ['observedAt', 'uint64'],
  ].map(([name, type]) => ({ name, type })),
  Resolution: [
    { name: 'orderId', type: 'bytes32' },
    { name: 'release', type: 'bool' },
  ],
};
const typed = (primaryType, message) => ({
  primaryType,
  message,
  domain,
  types: { [primaryType]: types[primaryType] },
});
const [chain, ...txs] = batch([
  ['eth_chainId'],
  ...report.actions.flatMap(({ hash }) => [
    ['eth_getTransactionByHash', hash],
    ['eth_getTransactionReceipt', hash],
  ]),
]);
assert.equal(Number(chain), chainId);
assert.deepEqual(
  report.actions.map((a) => a.action),
  ['deploy', 'approve', 'fundAndBind', 'resolveByAgreement'],
);
const actions = {};
for (const [i, { action, hash, inputHash, gasUsed, block }] of report.actions.entries()) {
  const tx = txs[i * 2],
    r = txs[i * 2 + 1];
  assert.equal(Number(tx.chainId), chainId);
  assert.equal(Number(tx.nonce), i);
  assert.equal(tx.type, '0x0');
  assert.equal(tx.hash, hash);
  assert.equal(keccak256(tx.input), inputHash);
  assert.equal(getAddress(tx.from), buyer);
  assert.equal(r.transactionHash, hash);
  assert.equal(r.blockHash, tx.blockHash);
  assert.equal(Number(r.blockNumber), block);
  assert.equal(Number(r.gasUsed), gasUsed);
  assert.equal(r.status, '0x1');
  const serializedTransaction = serializeTransaction(
    {
      type: 'legacy',
      chainId,
      nonce: i,
      gas: BigInt(tx.gas),
      gasPrice: BigInt(tx.gasPrice),
      value: 0n,
      to: tx.to ?? undefined,
      data: tx.input,
    },
    { v: BigInt(tx.v), r: tx.r, s: tx.s },
  );
  assert.equal(keccak256(serializedTransaction), hash);
  assert.equal(await recoverTransactionAddress({ serializedTransaction }), buyer);
  const events = parseEventLogs({ abi, logs: r.logs });
  const event = (name, address) => {
    const found = events.filter((e) => e.eventName === name && getAddress(e.address) === address);
    assert.equal(found.length, 1);
    return found[0].args;
  };
  let args;
  if (i === 0) {
    assert.equal(tx.to, null);
    assert.equal(getAddress(r.contractAddress), report.probe);
    assert.equal('0x' + tx.input.slice(-40), signer);
    assert.deepEqual(event('Transfer', token), { from: zeroAddress, to: buyer, value: amount });
  } else {
    assert.equal(getAddress(tx.to), i === 1 ? token : escrow);
    const decoded = decodeFunctionData({ abi, data: tx.input });
    assert.equal(decoded.functionName, action);
    args = decoded.args;
  }
  actions[action] = { event, args };
}
const approval = actions.approve;
assert.deepEqual(approval.args, [escrow, amount]);
assert.deepEqual(approval.event('Approval', token), {
  owner: buyer,
  spender: escrow,
  value: amount,
});
const funding = actions.fundAndBind;
const [order, signature, requestStartedAt, observedAt, proof] = funding.args;
assert.equal(order.buyer, buyer);
assert.equal(order.seller, seller);
assert.equal(order.amount, amount);
assert.equal(order.assetIds.length, report.steam.items);
assert.equal(Number(requestStartedAt), report.steam.started);
assert.equal(Number(observedAt), report.steam.observed);
assert.ok(requestStartedAt <= observedAt && observedAt <= order.fundBy);
const sale = typed('Order', order);
assert.equal(hashTypedData(sale), orderId);
assert.ok(await verifyTypedData({ ...sale, address: seller, signature }));
const { offerId, buyerSteamId, sellerSteamId, assetIds } = order;
const pending = typed('PendingOffer', {
  orderId,
  offerId,
  buyerSteamId,
  sellerSteamId,
  sellerItemsHash: keccak256(concat(assetIds.map((id) => numberToHex(id, { size: 32 })))),
  buyerItemsHash: keccak256('0x'),
  requestStartedAt,
  observedAt,
});
assert.ok(await verifyTypedData({ ...pending, signature: proof, address: signer }));
assert.deepEqual(funding.event('FundedAndBound', escrow), {
  orderId,
  seller,
  buyer,
  amount,
  offerId,
});
assert.deepEqual(funding.event('Transfer', token), { from: buyer, to: escrow, value: amount });
const refund = actions.resolveByAgreement;
assert.equal(refund.args[0], orderId);
assert.equal(refund.args[1], false);
for (const [index, address] of [seller, buyer].entries()) {
  assert.ok(
    await verifyTypedData({
      ...typed('Resolution', { orderId, release: false }),
      address,
      signature: refund.args[index + 2],
    }),
  );
}
assert.deepEqual(refund.event('Resolved', escrow), { orderId, state: 3, tradeId: 0n });
assert.deepEqual(refund.event('Transfer', token), { from: escrow, to: buyer, value: amount });

const calls = [
  [verifier, 'signer'],
  [escrow, 'steamVerifier'],
  [escrow, 'paymentToken'],
  [token, 'decimals'],
  [token, 'symbol'],
  [token, 'totalSupply'],
  [token, 'balanceOf', buyer],
  [token, 'balanceOf', escrow],
  [token, 'balanceOf', seller],
  [token, 'allowance', buyer, escrow],
  [escrow, 'escrows', orderId],
];
const results = batch(
  calls.map(([to, functionName, ...args]) => [
    'eth_call',
    { to, data: encodeFunctionData({ abi, functionName, args }) },
    'latest',
  ]),
).map((data, i) => decodeFunctionResult({ abi, functionName: calls[i][1], data }));
const row = results.pop();
assert.deepEqual(results, [
  getAddress(signer),
  verifier,
  token,
  6,
  'fUSDC',
  amount,
  amount,
  0n,
  0n,
  0n,
]);
assert.deepEqual(row.slice(0, 4), [seller, amount, buyer, 3]);
assert.equal(row[5], offerId);
if (mode === '--recovery') {
  const { checkRecovery } = await import('./recovery.mjs');
  const result = await checkRecovery({
    batch,
    report,
    offerId,
    pendingDigest: hashTypedData(pending),
    proof,
    refund: refund.args,
  });
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(
    'Verified 4 signed Sapphire transactions, the registered signer, the order and both refund signatures.',
  );
  console.log(
    '1 fUSDC moved from buyer to escrow and back. Final state Refunded. Remaining allowance 0.',
  );
  console.log(
    'Run the separate hardware replay to verify the registration. Steam transcripts are private.',
  );
}
