// A single GetTradeOffer reply gives the partner's account ID. Require the
// opposite perspective on the same pending offer to corroborate the viewer.
// This diagnostic does not sign an order or establish wallet ownership.
import { inspect } from '../extension/observation.mjs';
import { check } from '../extension/steam.mjs';

function pending(offerId, snapshot, now) {
  const { offer } = inspect(snapshot, now);
  check(offer.offerId === offerId && offer.buyerCreated, 'Unexpected offer or creator.');
  check(offer.state === 2 && !offer.tradeId, 'Expected a pending offer.');
  check(Number.isSafeInteger(offer.expires) && offer.expires > now, 'Offer expired.');
  return offer;
}

export function checkPair(offerId, buyer, seller, now = Math.floor(Date.now() / 1000)) {
  const sent = pending(offerId, buyer, now);
  const received = pending(offerId, seller, now);
  check(sent.viewer === sent.buyer && received.viewer === received.seller, 'Wrong perspective.');
  check(sent.partner === received.viewer && received.partner === sent.viewer, 'Wrong partner.');
  check(sent.expires === received.expires, 'Offer expiries differ.');
  check(
    sent.assetIds.length === received.assetIds.length &&
      sent.assetIds.every((asset, index) => asset === received.assetIds[index]),
    'The two item lists differ.',
  );
  return {
    offerState: sent.state,
    expires: sent.expires,
    buyerCreated: true,
    reciprocalAccounts: true,
    sameOriginalAssets: true,
    items: sent.assetIds.length,
    outcome: 'pending',
  };
}
