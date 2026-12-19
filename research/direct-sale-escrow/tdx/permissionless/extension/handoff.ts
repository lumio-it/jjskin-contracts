import { z } from 'zod';
import { restoreOpening, signatureSchema } from '../orders.ts';
import { checkQuote, intended, type Config } from './order.ts';

declare const R7_BRIDGE: string;
const response = z.strictObject({ signature: signatureSchema.nullable() });
export class SyncError extends Error {}
type Request =
  | { action: 'read' | 'pending' }
  | { action: 'publish'; signature: string }
  | { action: 'cancelled'; started: number; observed: number; expiry: number };
async function post(body: Request): Promise<unknown> {
  try {
    const result = await fetch(R7_BRIDGE, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(
        body.action === 'publish' || body.action === 'read' ? 15000 : 180000,
      ),
    });
    const bytes = Number(result.headers.get('content-length'));
    if (
      !result.ok ||
      result.headers.get('content-type') !== 'application/json' ||
      !Number.isSafeInteger(bytes) ||
      bytes < 2 ||
      bytes > 16384 ||
      result.headers.has('content-encoding')
    )
      throw Error();
    return await result.json();
  } catch {
    throw new SyncError();
  }
}

// The bridge can relay a signature or signed evidence. All transaction fields
// are reconstructed from local pins and independently checked in wallet.ts.
export function orderHandoff(config: Config) {
  const { orderId, release } = config;
  const { version } = intended(config);
  async function syncQuote(saved?: unknown) {
    let { signature } = response.parse(await post({ action: 'read' }));
    if (signature === null && saved !== undefined) {
      const verified = await checkQuote(config, saved);
      signature = response.parse(await post({ action: 'publish', signature: verified })).signature;
    }
    if (signature === null) {
      if (saved !== undefined) throw new SyncError();
      return;
    }
    const quote = { orderId, version, signature };
    await checkQuote(config, quote);
    return quote;
  }
  function cancelled(saved: unknown) {
    const {
      opening: { started, observed, expiry },
    } = restoreOpening(saved, release, orderId);
    return post({ action: 'cancelled', started, observed, expiry });
  }
  return { syncQuote, pending: () => post({ action: 'pending' }), cancelled };
}
