import { isId } from './offer.ts';
// Read-only successor to the archived SteamTradeOfferAdapter and GetTradeStatus path.
// Treat imported observations as untrusted data, never as authorization to settle.
const baseId = 76561197960265728n;
function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
export function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(message);
}
export function id(value: unknown): string {
  check(isId(value), 'Enter a valid decimal ID.');
  return value;
}
function accountId(value: string) {
  const n = BigInt(id(value)) - baseId;
  check(n > 0n && n <= 0xffffffffn, 'Invalid Steam account ID.');
  return n;
}
function ordered(values: unknown[]) {
  return values.map(id).sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : a === b ? 0 : 1));
}
function assets(rows: unknown, allowMissing = false) {
  check(Array.isArray(rows) && rows.length > 0, 'Item details are missing.');
  const ids = ordered(
    rows.map((item: unknown) => {
      check(
        object(item) &&
          item.appid === 730 &&
          item.contextid === '2' &&
          (item.amount === '1' || item.amount === 1) &&
          (item.missing === undefined ||
            item.missing === false ||
            (allowMissing && item.missing === true)),
        'An item is missing or ineligible for this CS2 trade.',
      );
      return item.assetid;
    }),
  );
  check(new Set(ids).size === ids.length, 'Duplicate item ID.');
  return ids;
}
function empty(rows: unknown) {
  return rows === undefined || (Array.isArray(rows) && rows.length === 0);
}
function same(a: string[], b: string[]) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}
function time(value: unknown) {
  check(
    typeof value === 'number' && Number.isSafeInteger(value) && value > 0 && value <= 0xffffffff,
    'A valid Steam timestamp is required.',
  );
  return value;
}
export function inspectOffer(viewer: string, offerId: string, o: unknown) {
  const self = accountId(viewer);
  check(object(o) && id(o.tradeofferid) === id(offerId), 'No matching offer found.');
  check(typeof o.is_our_offer === 'boolean', 'The offer has no sender.');
  check(
    typeof o.accountid_other === 'string' || Number.isSafeInteger(o.accountid_other),
    'The other trader’s ID has an invalid format.',
  );
  const other = BigInt(id(String(o.accountid_other)));
  check(other <= 0xffffffffn && self !== other, 'The other trader’s ID is invalid.');
  const partner = String(baseId + other);
  const receiving = empty(o.items_to_give);
  check(receiving !== empty(o.items_to_receive), 'Only the seller can give items in this offer.');
  const state = o.trade_offer_state;
  // Steam may report missing=true after transfer. In that case only an
  // accepted offer paired with the exact original assets can pass inspect().
  const assetIds = assets(receiving ? o.items_to_receive : o.items_to_give, state === 3);
  check(typeof state === 'number' && Number.isInteger(state), 'The offer status is missing.');
  check(state === 3 || o.tradeid === undefined, 'The offer and trade statuses conflict.');
  const tradeId = state === 3 ? id(o.tradeid) : null;
  return {
    offerId,
    tradeId,
    assetIds,
    viewer,
    partner,
    buyer: receiving ? viewer : partner,
    seller: receiving ? partner : viewer,
    buyerCreated: receiving === o.is_our_offer,
    state,
    expires: o.expiration_time,
    offerEnd: o.settlement_date,
  };
}
export function inspectTrade(
  offer: ReturnType<typeof inspectOffer>,
  rows: unknown,
  startedAt: number,
): { kind: 'elapsed' | 'protected' | 'unknown' | 'reversed'; init: number; end?: number } {
  check(
    offer.state === 3 && Array.isArray(rows) && rows.length === 1,
    'Expected exactly one trade record.',
  );
  const t: unknown = rows[0];
  check(
    object(t) && id(t.tradeid) === offer.tradeId && t.steamid_other === offer.partner,
    'The trade ID or the other trader does not match.',
  );
  const receiving = offer.viewer === offer.buyer;
  check(empty(receiving ? t.assets_given : t.assets_received), 'The buyer also gave items.');
  const ids = assets(receiving ? t.assets_received : t.assets_given);
  check(same(ids, offer.assetIds), 'The original item IDs differ from the offer.');
  const init = time(t.time_init);
  check(init <= time(startedAt), 'The trade timestamp is later than the snapshot.');
  if (t.status === 12) return { kind: 'reversed', init };
  if (t.status !== 3 || !t.time_settlement) return { kind: 'unknown', init };
  const end = time(t.time_settlement);
  check(
    end >= init && (offer.offerEnd === undefined || offer.offerEnd === 0 || offer.offerEnd === end),
    'The protection deadline is inconsistent.',
  );
  return { kind: startedAt >= end ? 'elapsed' : 'protected', init, end };
}
