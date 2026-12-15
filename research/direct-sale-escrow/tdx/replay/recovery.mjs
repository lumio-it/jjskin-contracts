// Validate a statement about an earlier order. This never asks Steam for a new observation.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  decodeFunctionResult,
  encodeFunctionData,
  hashTypedData,
  numberToHex,
  parseAbi,
  verifyTypedData,
  zeroHash,
} from 'viem';

const types = {
  OrderRecovery: ['orderId', 'challenge', 'certificateSha256'].map((name) => ({
    name,
    type: 'bytes32',
  })),
};
const domain = (escrow) => ({
  name: 'CS2 Steam Trade Escrow',
  version: '3',
  chainId: 23295,
  verifyingContract: escrow,
});
const statement = (escrow, message) => ({
  primaryType: 'OrderRecovery',
  domain: domain(escrow),
  types,
  message,
});

export async function verifyRecovery(
  receipt,
  { chainId, orderId, signer, escrow, challenge, certificateSha256 },
) {
  assert.equal(chainId, 23295);
  assert.match(challenge, /^0x[0-9a-f]{64}$/);
  assert.notEqual(challenge, zeroHash);
  assert.match(certificateSha256, /^0x[0-9a-f]{64}$/);
  assert.notEqual(certificateSha256, zeroHash);
  const { recoverySignature, ...message } = receipt;
  assert.deepEqual(message, { orderId, challenge, certificateSha256 });
  assert.match(recoverySignature, /^0x[0-9a-f]{130}$/);
  const typed = statement(escrow, message);
  assert.ok(await verifyTypedData({ ...typed, address: signer, signature: recoverySignature }));
  return hashTypedData(typed);
}

const evidence = new URL('../evidence/2026-12-14-order-recovery/', import.meta.url);
const read = (name) => JSON.parse(readFileSync(new URL(name + '.json', evidence), 'utf8'));

export async function checkReceipts() {
  const report = read('../2026-12-14-restart/sapphire');
  const original = read('../2026-12-14-restart/before/registration');
  const registration = read('registration');
  const pins = read('probe');
  const meta = registration.body.metadata;
  const cert = createHash('sha256')
    .update(readFileSync(new URL('server.der', evidence)))
    .digest('hex');
  assert.equal(report.chainId, 23295);
  assert.equal(original.body.app, pins.appId);
  assert.equal(registration.body.app, pins.appId);
  assert.equal(registration.hash, pins.registrationTx);
  assert.equal(meta['net.oasis.app.probe'], pins.marker);
  assert.equal(meta['net.oasis.app.cert'], cert);
  assert.notEqual(original.body.metadata['net.oasis.app.cert'], cert);
  assert.notEqual(
    original.body.ect.node_endorsement.public_key,
    registration.body.ect.node_endorsement.public_key,
  );
  assert.equal(original.body.metadata['net.oasis.app.verifier'], report.signer);
  assert.equal(meta['net.oasis.app.verifier'], report.signer);
  assert.ok(report.actions[3].block < registration.round);
  const receipts = [read('signed-receipt-0'), read('signed-receipt-1')];
  assert.notEqual(receipts[0].receipt.challenge, receipts[1].receipt.challenge);
  for (const row of receipts) {
    assert.equal(row.registration, registration.hash);
    const digest = await verifyRecovery(row.receipt, {
      ...report,
      challenge: row.receipt.challenge,
      certificateSha256: '0x' + cert,
    });
    assert.equal(digest, row.digest);
  }
  return receipts;
}

const abi = parseAbi([
  'function verify(bytes32 statement,bytes proof) view returns (bool)',
  'function balanceOf(address) view returns (uint256)',
  'function escrows(bytes32) view returns (address,uint96,address,uint8,uint64,uint64)',
  'function usedTrade(uint64) view returns (bool)',
  'function MIN_PROTECTION() view returns (uint256)',
  'function FINALITY_MARGIN() view returns (uint256)',
  'struct SteamEvidence { uint64 offerId; uint64 tradeId; uint64 tradeStartedAt; uint64 requestStartedAt; uint64 observedAt; uint64 protectionEndsAt; uint8 outcome; }',
  'function hashEvidence(bytes32 orderId, SteamEvidence evidence) view returns (bytes32)',
  'function settle(bytes32 orderId, SteamEvidence evidence, bytes proof)',
  'function resolveByAgreement(bytes32 orderId,bool release,bytes sellerSignature,bytes buyerSignature)',
]);
function call(block, to, functionName, ...args) {
  return ['eth_call', { to, data: encodeFunctionData({ abi, functionName, args }) }, block];
}
const decode = (functionName, data) => decodeFunctionResult({ abi, functionName, data });

export async function checkRecovery({ batch, report, offerId, pendingDigest, proof, refund }) {
  const rows = await checkReceipts();
  const { escrow, token, verifier, orderId, buyer, seller, actions } = report;
  const block = numberToHex(actions[2].block + 1);
  assert.ok(Number(block) < actions[3].block);
  // Replay the original, valid cooperative refund as a read-only positive control.
  const [header, state, balance, used, control, protection, margin] = batch([
    ['eth_getBlockByNumber', block, false],
    call(block, escrow, 'escrows', orderId),
    call(block, token, 'balanceOf', escrow),
    call(block, escrow, 'usedTrade', 1n),
    call(block, escrow, 'resolveByAgreement', ...refund),
    call(block, escrow, 'MIN_PROTECTION'),
    call(block, escrow, 'FINALITY_MARGIN'),
  ]);
  assert.equal(header.number, block);
  const bound = decode('escrows', state);
  assert.deepEqual(bound.slice(0, 4), [seller, 1000000n, buyer, 1]);
  assert.equal(bound[5], offerId);
  assert.equal(decode('balanceOf', balance), 1000000n);
  assert.equal(decode('usedTrade', used), false);
  assert.equal(control, '0x');
  const started = bound[4],
    now = BigInt(header.timestamp);
  assert.ok(now >= started);
  const end = started + decode('MIN_PROTECTION', protection);
  assert.ok(now < end);
  // Synthetic fields exercise the contract's exact digests. No Steam outcome is claimed.
  const evidence = (outcome, tradeId, tradeStartedAt, observedAt, protectionEndsAt = 0n) => ({
    offerId,
    tradeId,
    tradeStartedAt,
    requestStartedAt: observedAt,
    observedAt,
    protectionEndsAt,
    outcome,
  });
  const delivered = evidence(1, 1n, started, end + decode('FINALITY_MARGIN', margin), end);
  const failed = evidence(2, 0n, 0n, now);
  const reversed = evidence(3, 1n, started, now);
  const digests = batch(
    [delivered, failed, reversed].map((e) => call(block, escrow, 'hashEvidence', orderId, e)),
  ).map((d) => decode('hashEvidence', d));
  const verify = (hash, sig) => call('latest', verifier, 'verify', hash, sig);
  const results = rows.map(({ digest, receipt }, i) => {
    const { recoverySignature: sig, ...message } = receipt;
    const typed = statement(escrow, message);
    const wrongDomain = (patch) =>
      hashTypedData({ ...typed, domain: { ...typed.domain, ...patch } });
    const wrongMessage = (patch) => hashTypedData({ ...typed, message: { ...message, ...patch } });
    const checks = {
      originalFunding: verify(pendingDigest, proof),
      recovery: verify(digest, sig),
      otherChallenge: verify(rows[1 - i].digest, sig),
      otherOrder: verify(wrongMessage({ orderId: zeroHash }), sig),
      otherCertificate: verify(wrongMessage({ certificateSha256: zeroHash }), sig),
      otherEscrow: verify(wrongDomain({ verifyingContract: verifier }), sig),
      otherChain: verify(wrongDomain({ chainId: 1 }), sig),
      pending: verify(pendingDigest, sig),
      delivered: verify(digests[0], sig),
      failedOffer: verify(digests[1], sig),
      reversed: verify(digests[2], sig),
    };
    const answers = batch(Object.values(checks)).map((d) => decode('verify', d));
    const verified = Object.fromEntries(Object.keys(checks).map((k, index) => [k, answers[index]]));
    for (const [use, accepted] of Object.entries(verified)) {
      assert.equal(accepted, use === 'originalFunding' || use === 'recovery', use);
    }
    const settle = (at) =>
      [failed, reversed].map((e) => call(at, escrow, 'settle', orderId, e, sig));
    const fundedReverts = batch(settle(block), 'InvalidEvidence()');
    const refundedReverts = batch(settle('latest'), 'InvalidState()');
    const agreementReverts = batch(
      [
        call(block, escrow, 'resolveByAgreement', orderId, false, sig, refund[3]),
        call(block, escrow, 'resolveByAgreement', orderId, false, refund[2], sig),
      ],
      'InvalidSignature()',
    );
    return { digest, verified, fundedReverts, refundedReverts, agreementReverts };
  });
  return {
    chainId: report.chainId,
    escrow,
    verifier,
    orderId,
    block: Number(block),
    blockHash: header.hash,
    historicalState: 'Bound',
    historicalEscrowFUSDC: '1',
    originalRefundCallSucceeded: true,
    finalState: 'Refunded',
    finalEscrowFUSDC: '0',
    settleOrder: ['FailedOffer', 'Reversed'],
    agreementOrder: ['replace seller signature', 'replace buyer signature'],
    deliveredCheck: 'Digest only. Protection had not elapsed at the funded block.',
    results,
  };
}
