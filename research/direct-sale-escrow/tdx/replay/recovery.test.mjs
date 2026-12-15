import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkReceipts, verifyRecovery } from './recovery.mjs';

const report = JSON.parse(
  readFileSync(new URL('../evidence/2026-12-14-restart/sapphire.json', import.meta.url)),
);

test('two recovery receipts match the original order, new certificate and registered signer', async () => {
  const [first, second] = await checkReceipts();
  assert.notEqual(first.digest, second.digest);
  assert.notEqual(first.receipt.recoverySignature, second.receipt.recoverySignature);
});

test('an old response cannot answer another challenge or authorise another order', async () => {
  const [{ receipt }, other] = await checkReceipts();
  const expected = {
    ...report,
    challenge: receipt.challenge,
    certificateSha256: receipt.certificateSha256,
  };
  for (const changed of [
    { challenge: other.receipt.challenge },
    { certificateSha256: report.orderId },
    { orderId: other.digest },
  ]) {
    await assert.rejects(verifyRecovery(receipt, { ...expected, ...changed }));
    await assert.rejects(verifyRecovery({ ...receipt, ...changed }, { ...expected, ...changed }));
  }
  for (const changed of [{ escrow: report.verifier }, { signer: report.seller }, { chainId: 1 }]) {
    await assert.rejects(verifyRecovery(receipt, { ...expected, ...changed }));
  }
  await assert.rejects(verifyRecovery({ ...receipt, outcome: 1 }, expected));
});
