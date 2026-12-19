export type Role = 'buyer' | 'seller';
export type ItemCounts = Readonly<{ give: number; receive: number }>;
export type Room = Readonly<{
  offer: string;
  buyer: string;
  seller: string;
  items: readonly string[];
}>;
export type Offer = Readonly<{ id: string; sent: boolean; items: ItemCounts }>;
export type MarketplaceOrder = Readonly<{
  status: 'found';
  offerId: string;
  role: Role;
  source: 'direct' | 'brokered';
  state: string;
  count: number;
  sent: boolean | null;
}>;
export type AccountProblem = { status: 'signin' } | { status: 'wrong-account' };
export type Lookup =
  MarketplaceOrder | AccountProblem | { status: 'unknown' } | { status: 'unavailable' };
type Decision =
  | { kind: 'marketplace'; order: MarketplaceOrder }
  | { kind: 'discuss'; reason: 'signin' | 'unknown' }
  | { kind: 'blocked'; reason: Exclude<Lookup['status'], 'found'> | 'mismatch' };

const steamBase = 76561197960265728n;
export function isId(input: unknown): input is string {
  return typeof input === 'string' && /^[1-9]\d{0,19}$/.test(input) && BigInt(input) < 2n ** 64n;
}
export function isAccount(value: unknown): value is string {
  return isId(value) && BigInt(value) > steamBase && BigInt(value) <= steamBase + 0xffffffffn;
}
export function steamAccount(profile: string | undefined): string | undefined {
  if (!isId(profile) || BigInt(profile) > 0xffffffffn) return;
  return String(steamBase + BigInt(profile));
}
export const steamClass = /^classinfo\/730\/([1-9]\d{0,19})\/(0|[1-9]\d{0,19})$/;
export function isClass(value: unknown): value is string {
  const match = typeof value === 'string' && steamClass.exec(value);
  return !!match && isId(match[1]) && BigInt(match[2] ?? '-1') <= 0xffffffffffffffffn;
}
export function matchesSide(items: ItemCounts, role: Role, count: number) {
  return (
    Number.isSafeInteger(count) &&
    count > 0 &&
    items.give === (role === 'buyer' ? 0 : count) &&
    items.receive === (role === 'buyer' ? count : 0)
  );
}

// Only a request created by the buyer is eligible for a price discussion.
// Multiplicity matters. Two copies of a class must survive normalization.
export function discussionRoom(
  offer: Offer,
  participants: { buyer?: string; seller?: string; viewer?: string },
  classes: readonly (string | null)[],
): Room | undefined {
  const { buyer, seller, viewer } = participants;
  if (
    !isId(offer.id) ||
    !isAccount(buyer) ||
    !isAccount(seller) ||
    buyer === seller ||
    viewer !== (offer.sent ? buyer : seller) ||
    classes.length > 64 ||
    !matchesSide(offer.items, offer.sent ? 'buyer' : 'seller', classes.length) ||
    !classes.every(isClass)
  )
    return;
  return { offer: offer.id, buyer, seller, items: [...classes].sort() };
}

export function routeOffer(offer: Offer, lookup: Lookup, room?: Room): Decision {
  if (lookup.status === 'found') {
    if (
      lookup.offerId !== offer.id ||
      lookup.sent !== offer.sent ||
      !matchesSide(offer.items, lookup.role, lookup.count)
    )
      return { kind: 'blocked', reason: 'mismatch' };
    return { kind: 'marketplace', order: lookup };
  }
  if (
    room &&
    room.offer === offer.id &&
    (lookup.status === 'signin' || lookup.status === 'unknown')
  )
    return { kind: 'discuss', reason: lookup.status };
  return { kind: 'blocked', reason: lookup.status };
}

// Both rooms use sorted item classes. Storage can reorder object properties.
export function sameRoom(a: Room | undefined, b: Room): boolean {
  return (
    !!a &&
    a.offer === b.offer &&
    a.buyer === b.buyer &&
    a.seller === b.seller &&
    a.items.length === b.items.length &&
    a.items.every((item, i) => item === b.items[i])
  );
}
