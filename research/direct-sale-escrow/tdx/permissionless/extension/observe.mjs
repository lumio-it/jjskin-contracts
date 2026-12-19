// Operator-side, before the browser receives its proof. No cookies, raw Steam
// responses, hostnames or transaction payloads go to the extension.
import assert from 'node:assert/strict';
import { inspectOffer } from '../../../extension/domain/steam.ts';
import { openR7Observation } from '../transport.mjs';
import { pendingOffer, terminalEvidence, restoreOpening } from '../orders.ts';
import { intended } from './order.ts';
import { r7SettlementCall } from '../r7-client.ts';
import { waitForObservation } from './receipt.ts';

export async function observeRefundTest({ chain, config, source, prove }, saved) {
  const { terms, orderId, release } = config;
  const { order } = intended(config);
  const { buyerSteamId, sellerSteamId, assetIds, intent } = terms;
  const request =
    saved === undefined
      ? { orderId, terms }
      : { orderId, opening: restoreOpening(saved, release, orderId).opening };
  const channel = await openR7Observation(chain, release, source, request);
  try {
    async function read(role, state) {
      const raw = await prove({ role, offer: intent.offer, forward: channel.forward });
      const offer = inspectOffer(
        role === 'buyer' ? buyerSteamId : sellerSteamId,
        intent.offer,
        raw,
      );
      assert.ok(offer.buyerCreated && offer.state === state);
      assert.equal(offer.buyer, buyerSteamId);
      assert.equal(offer.seller, sellerSteamId);
      assert.deepEqual(offer.assetIds, assetIds);
      return offer;
    }
    let receipt;
    if (saved === undefined) {
      const sent = await read('buyer', 2);
      const received = await read('seller', 2);
      receipt = await channel.receipt();
      const { opening, signature, statement } = pendingOffer(receipt, release, orderId);
      assert.equal(opening.started, channel.timestamp);
      assert.equal(opening.expiry, sent.expires);
      assert.equal(opening.expiry, received.expires);
      await channel.proof(statement, signature);
      receipt = { opening, signature };
    } else {
      // This particular rehearsal authorizes cancellation only, never delivery.
      await read('buyer', 6);
      receipt = await channel.receipt();
      assert.equal(receipt.outcome, 'failed');
      assert.equal(receipt.buyerView, true);
      assert.equal(receipt.items, assetIds.length);
      const { evidence } = terminalEvidence(receipt, orderId, order.offerId);
      assert.equal(evidence.requestStartedAt, BigInt(channel.timestamp));
      assert.equal(evidence.tradeId, 0n);
      assert.equal(evidence.tradeStartedAt, 0n);
      assert.equal(evidence.protectionEndsAt, 0n);
      await waitForObservation(chain, evidence.observedAt);
      await r7SettlementCall(chain, release, request, receipt, channel);
      const { signature, items, orderId: result, buyerView, outcome, evidence: wire } = receipt;
      receipt = { signature, items, orderId: result, buyerView, outcome, evidence: wire };
    }
    return {
      signer: source.signer,
      header: source.header,
      certificateSha256: channel.certificateSha256,
      receipt,
    };
  } finally {
    channel.close();
  }
}
