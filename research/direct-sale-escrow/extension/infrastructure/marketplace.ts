import type { Listings } from '../application/messages.ts';
import { z } from 'zod';
import { lookupForViewer as lookup, type Viewer } from '../application/lookup.ts';
import { isAccount, isId, type Lookup } from '../domain/offer.ts';

const account = z.discriminatedUnion('isAuthenticated', [
  z.object({ isAuthenticated: z.literal(false) }),
  z.object({ isAuthenticated: z.literal(true), userId: z.string().min(1), steamId: z.string() }),
]);
const orderSchema = z.object({
  offerId: z.string().refine(isId),
  role: z.enum(['buyer', 'seller']),
  source: z.enum(['direct', 'brokered']),
  state: z.string().regex(/^[a-zA-Z_]{1,64}$/),
  count: z.int().positive(),
  sent: z.boolean().nullable(),
});
const listingSchema = z.object({
  success: z.literal(true),
  count: z.int().nonnegative(),
  listings: z.array(
    z.object({
      sellerId: z.string(),
      status: z.enum(['ACTIVE', 'RESERVED']),
      steamAssetId: z.string().refine(isId),
    }),
  ),
});
type ListingStatus = 'ACTIVE' | 'RESERVED';
const api = 'https://jjskin.com/api/';
function get(path: string, request: typeof fetch) {
  return request(api + path, {
    credentials: 'include',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    signal: AbortSignal.timeout(8000),
  });
}
const envelope = z.object({ result: z.object({ data: z.object({ json: z.unknown() }) }) });
async function dashboard(request: typeof fetch, status?: ListingStatus): Promise<unknown> {
  const endpoint =
    status === undefined
      ? 'auth.check'
      : 'listings.myListings?input=' + encodeURIComponent(JSON.stringify({ json: { status } }));
  const response = await get('trpc/' + endpoint, request);
  if (!response.ok) throw Error('Dashboard unavailable');
  return envelope.parse(await response.json()).result.data.json;
}

async function accountFor(viewer: string, request: typeof fetch): Promise<Viewer> {
  if (!isAccount(viewer)) throw Error('No Steam viewer');
  const user = account.parse(await dashboard(request));
  if (!user.isAuthenticated) return { status: 'signin' };
  if (user.steamId !== viewer) return { status: 'wrong-account' };
  return { status: 'matched', userId: user.userId };
}

export function lookupForViewer(offerId: string, viewer: string, request = fetch): Promise<Lookup> {
  if (!isId(offerId)) return Promise.reject(Error('Invalid offer'));
  return lookup(
    { account: (id) => accountFor(id, request), order: (id) => marketplaceOrder(id, request) },
    offerId,
    viewer,
  );
}

export async function marketplaceOrder(offerId: string, request = fetch): Promise<Lookup> {
  if (!isId(offerId)) throw Error('Invalid offer');
  const response = await get('extension/trade?offer=' + offerId, request);
  if (
    response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json'
  )
    return { status: 'unavailable' };
  const payload: unknown = await response.json();
  if (!response.ok) {
    const error = z.object({ error: z.string() }).safeParse(payload).data?.error;
    if (response.status === 401 && error === 'Sign in to JJSKIN') return { status: 'signin' };
    if (response.status === 404 && error === 'No unique order') return { status: 'unknown' };
    return { status: 'unavailable' };
  }
  const order = orderSchema.parse(payload);
  if (order.offerId !== offerId || (order.source === 'brokered' && order.role !== 'buyer'))
    throw Error('Invalid marketplace order');
  return { status: 'found', ...order };
}

// Compare exact assets on-device. Only counts go back to the Steam page.
export async function sellerListings(
  assets: readonly string[],
  seller: string,
  request = fetch,
): Promise<Listings> {
  if (
    !Array.isArray(assets) ||
    !assets.length ||
    assets.length > 64 ||
    !assets.every(isId) ||
    new Set(assets).size !== assets.length
  )
    throw Error('Invalid assets');
  const viewer = await accountFor(seller, request);
  if (viewer.status !== 'matched') return viewer;
  const states = ['ACTIVE', 'RESERVED'] as const;
  const results = await Promise.all(
    states.map(async (status) => listingSchema.parse(await dashboard(request, status))),
  );
  const relevant = new Map<string, ListingStatus>();
  for (const [index, result] of results.entries()) {
    if (result.count !== result.listings.length) throw Error('Incomplete listings');
    for (const row of result.listings) {
      if (row.sellerId !== viewer.userId || row.status !== states[index])
        throw Error('Listing mismatch');
      if (assets.includes(row.steamAssetId)) relevant.set(row.steamAssetId, row.status);
    }
  }
  const reserved = [...relevant.values()].filter((s) => s === 'RESERVED').length;
  return { status: 'checked', active: relevant.size - reserved, reserved, total: assets.length };
}
