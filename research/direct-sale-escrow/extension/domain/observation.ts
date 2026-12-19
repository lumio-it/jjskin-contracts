import { check, id, inspectOffer, inspectTrade } from './steam.ts';

type Terms = {
  orderId: string;
  offerId: string;
  buyerSteamId: string;
  sellerSteamId: string;
  assetIds: readonly string[];
  seller: string;
  buyer: string;
  amount: number;
  fundBy: number;
};
type Bound = Pick<Terms, 'orderId' | 'offerId' | 'amount' | 'buyer' | 'seller'> & {
  state: number;
  boundAt: number;
};
interface Snapshot {
  offer: ReturnType<typeof inspectOffer>;
  trade?: ReturnType<typeof inspectTrade>;
  startedAt: number;
}
function field(input: unknown, key: string): unknown {
  if (!input || typeof input !== 'object' || !Object.hasOwn(input, key)) return;
  return Reflect.get(input, key);
}

// API snapshots are diagnostics only. A verifier must authenticate the original
// responses, the account perspective and the request times independently.
export function inspect(input: unknown, now = Math.floor(Date.now() / 1000)): Snapshot {
  const startedAt = field(input, 'startedAt');
  const offer = field(input, 'offer');
  const status = field(input, 'status');
  const viewer = id(field(input, 'viewer'));
  const offerId = id(field(input, 'offerId'));
  check(
    typeof startedAt === 'number' &&
      Number.isSafeInteger(startedAt) &&
      startedAt > 0 &&
      startedAt <= now,
    'Invalid snapshot timestamp.',
  );
  const observed = inspectOffer(viewer, offerId, field(field(offer, 'response'), 'offer'));
  if (!observed.tradeId) {
    check(status === undefined, 'An unaccepted offer cannot have a trade record.');
    return { offer: observed, startedAt };
  }
  const trade = inspectTrade(observed, field(field(status, 'response'), 'trades'), startedAt);
  return { offer: observed, startedAt, trade };
}

// A successful match is necessary, not sufficient, for the chain verifier.
// "terms" and "bound" must come from independent signature and chain checks.
export function compareOrder(snapshot: Snapshot, terms: Terms, bound: Bound | null = null) {
  const { offer: o, trade, startedAt } = snapshot;
  check(
    typeof terms.orderId === 'string' &&
      /^0x[0-9a-f]{64}$/.test(terms.orderId) &&
      o.offerId === id(terms.offerId),
    'The Steam offer ID does not match the order.',
  );
  check(
    o.buyerCreated && o.buyer === terms.buyerSteamId && o.seller === terms.sellerSteamId,
    'The accounts or offer sender do not match.',
  );
  check(
    o.assetIds.length === terms.assetIds.length &&
      o.assetIds.every((v, i) => v === terms.assetIds[i]),
    'The items differ from the signed quote.',
  );
  if (!bound) {
    check(
      o.state === 2 &&
        typeof o.expires === 'number' &&
        Number.isSafeInteger(o.expires) &&
        o.expires > startedAt &&
        startedAt <= terms.fundBy,
      'This offer is ineligible for payment.',
    );
    return 'pending';
  }
  check(
    bound.orderId === terms.orderId &&
      bound.offerId === o.offerId &&
      bound.state === 1 &&
      /^0x[0-9a-f]{40}$/.test(terms.seller) &&
      /^0x[0-9a-f]{40}$/.test(terms.buyer) &&
      terms.seller !== terms.buyer &&
      Number.isSafeInteger(terms.amount) &&
      terms.amount > 0 &&
      bound.seller === terms.seller &&
      bound.buyer === terms.buyer &&
      bound.amount === terms.amount &&
      Number.isSafeInteger(bound.boundAt) &&
      bound.boundAt > 0 &&
      startedAt >= bound.boundAt,
    'No matching escrow found.',
  );
  if ([5, 6, 7, 10].includes(o.state)) return 'failed';
  if (!trade) return 'wait';
  check(trade.init >= bound.boundAt, 'The trade predates funding.');
  return trade.kind === 'elapsed' ? 'delivered' : trade.kind === 'reversed' ? 'reversed' : 'wait';
}

// Draft only. Mirrors the archived SteamTradeOfferAdapter's buyer-first mapping.
export function buyerDraft(terms: Pick<Terms, 'assetIds' | 'sellerSteamId'>) {
  check(Array.isArray(terms.assetIds) && terms.assetIds.length > 0, 'Select the seller’s items.');
  const items = terms.assetIds.map((v, i) => {
    check(
      i === 0 || BigInt(v) > BigInt(terms.assetIds[i - 1] ?? '0'),
      'Item IDs must be in strictly increasing order.',
    );
    return { appid: 730, contextid: '2', amount: 1, assetid: id(v) };
  });
  const side = (assets: typeof items) => ({ assets, currency: [], ready: false });
  return {
    partner: id(terms.sellerSteamId),
    json_tradeoffer: { newversion: true, version: 4, me: side([]), them: side(items) },
  };
}
