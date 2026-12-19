import { z } from 'zod';
import { canPrice, totalCents, type PriceResult, type ReferencePrice } from '../domain/pricing.ts';

const reference = z.object({
  currency: z.literal('USD'),
  amount: z.number().positive(),
  source: z.enum(['marketplace_active', 'marketplace_recent']),
  timestamp: z.string().optional(),
});
const responseSchema = z.object({
  result: z.object({ data: z.object({ json: z.record(z.string(), z.unknown()) }) }),
});

// Reference data only. This endpoint is public. Never forward the Steam URL,
// asset records, a trade message, browser credentials or a wallet to the API.
const endpoint = 'https://jjskin.com/api/trpc/prices.getBatch?input=';
const maxAge = 5 * 60 * 1000;
const maxEntries = 2048;

function priceRow(input: unknown, now: number): ReferencePrice | null {
  const result = reference.safeParse(input);
  if (!result.success) return null;
  const row = result.data;
  const cents = Math.round(row.amount * 100);
  if (!Number.isSafeInteger(cents) || cents <= 0 || Math.abs(row.amount * 100 - cents) > 1e-6)
    return null;
  const historical = row.source === 'marketplace_recent';
  const timestamp = typeof row.timestamp === 'string' ? Date.parse(row.timestamp) : NaN;
  if (
    (historical || row.timestamp !== undefined) &&
    (!Number.isFinite(timestamp) || timestamp <= 0 || timestamp > now + 60000)
  )
    return null;
  return { cents, historical, timestamp: Number.isFinite(timestamp) ? timestamp : null };
}

// The tRPC procedure accepts 100 names. Long, percent-encoded names can hit
// an upstream request-line limit before that number.
function* batches(names: string[]) {
  let batch: string[] = [];
  let size = 0;
  for (const name of names) {
    const length = encodeURIComponent(JSON.stringify(name)).length + 3;
    if (batch.length === 100 || size + length > 5500) {
      yield batch;
      batch = [];
      size = 0;
    }
    batch.push(name);
    size += length;
  }
  if (batch.length) yield batch;
}

export function priceLookup(request = fetch, clock = Date.now) {
  const cache = new Map<string, { match: ReferencePrice | null; expires: number }>();
  const pending = new Map<string, Promise<void>>();
  async function download(marketHashNames: string[]) {
    const input = encodeURIComponent(JSON.stringify({ json: { marketHashNames } }));
    const response = await request(endpoint + input, {
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(12000),
    });
    if (!response.ok) throw Error('JJSKIN prices unavailable');
    const rows = responseSchema.parse(await response.json()).result.data.json;
    if (!rows || typeof rows !== 'object' || Array.isArray(rows))
      throw Error('Invalid price response');
    const now = clock();
    for (const name of marketHashNames) {
      const match = Object.hasOwn(rows, name) ? priceRow(rows[name], now) : null;
      cache.set(name, { match, expires: now + maxAge });
      if (cache.size > maxEntries) {
        const first = cache.keys().next();
        if (!first.done) cache.delete(first.value);
      }
    }
  }
  return async (names: (string | null)[]): Promise<PriceResult> => {
    if (
      !Array.isArray(names) ||
      !names.length ||
      names.length > 256 ||
      !names.every((name) => name === null || (typeof name === 'string' && name.length <= 256))
    )
      throw Error('Invalid items');

    const unique = [...new Set(names.filter(canPrice))];
    const now = clock();
    const needed = unique.filter((name) => {
      if ((cache.get(name)?.expires ?? 0) > now || pending.has(name)) return false;
      cache.delete(name);
      return true;
    });
    for (const batch of batches(needed)) {
      const task = download(batch).finally(() => {
        for (const name of batch) pending.delete(name);
      });
      for (const name of batch) pending.set(name, task);
    }
    await Promise.all(new Set(unique.map((name) => pending.get(name))));
    let expires = clock() + maxAge;
    const matches = names.map((name) => {
      const entry = name && cache.get(name);
      if (!entry || entry.expires <= clock()) return null;
      expires = Math.min(expires, entry.expires);
      return entry.match;
    });
    return { matches, total: totalCents(matches), expires };
  };
}
