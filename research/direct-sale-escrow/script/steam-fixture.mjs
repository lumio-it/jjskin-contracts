// Synthetic IEconService responses for an order paid on a local chain.
// The fixture models both account perspectives and singly omitted arrays.
import { buyerDraft } from '../extension/observation.mjs';
export function fixture({
  terms,
  offerId,
  startedAt,
  role,
  tradeId,
  init,
  reversed = false,
  offerState = 2,
  missingDeadline = false,
}) {
  const draft = buyerDraft(terms);
  const buyer = role === 'buyer';
  const viewer = buyer ? terms.buyerSteamId : terms.sellerSteamId;
  const partner = buyer ? draft.partner : terms.buyerSteamId;
  const items = draft.json_tradeoffer.them.assets.map((item) => ({
    ...item,
    amount: String(item.amount),
  }));
  const end = init + 7 * 86400;
  const offer = {
    tradeofferid: offerId,
    accountid_other: Number(BigInt(partner) - 76561197960265728n),
    trade_offer_state: tradeId ? 3 : offerState,
    is_our_offer: buyer,
    expiration_time: tradeId ? 0 : offerState === 5 ? startedAt - 1 : startedAt + 3600,
    [buyer ? 'items_to_receive' : 'items_to_give']: items
      .map((item) => ({ ...item, missing: !!tradeId }))
      .reverse(),
    ...(tradeId ? { tradeid: tradeId, settlement_date: end } : {}),
  };
  const base = { viewer, offerId, startedAt, offer: { response: { offer } } };
  if (!tradeId) return base;
  const trade = {
    tradeid: tradeId,
    steamid_other: partner,
    time_init: init,
    status: reversed ? 12 : 3,
    [buyer ? 'assets_received' : 'assets_given']: items,
    ...(reversed || missingDeadline ? {} : { time_settlement: end }),
  };
  return { ...base, status: { response: { trades: [trade] } } };
}
