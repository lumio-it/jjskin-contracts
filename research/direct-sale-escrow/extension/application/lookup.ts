import type { AccountProblem, Lookup } from '../domain/offer.ts';

export type Viewer = AccountProblem | { status: 'matched'; userId: string };
export interface OrderReader {
  account(viewer: string): Promise<Viewer>;
  order(offer: string): Promise<Lookup>;
}

// A Steam page contains many private offer numbers. Check the user before
// disclosing even one and discard a match if they switched accounts in flight.
export async function lookupForViewer(
  reader: OrderReader,
  offerId: string,
  viewer: string,
): Promise<Lookup> {
  const account = await reader.account(viewer);
  if (account.status !== 'matched') return account;
  const result = await reader.order(offerId);
  if (result.status !== 'found') return result;
  const current = await reader.account(viewer);
  if (current.status !== 'matched' || current.userId !== account.userId)
    return { status: 'wrong-account' };
  return result;
}
