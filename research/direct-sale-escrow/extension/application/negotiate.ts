import { zeroHash } from 'viem';
import { lifetime, amount, digest } from '../../exchange/protocol.mjs';
import type { Action, PriceMessage, SignedPrice, History } from '../domain/discussion.ts';
import type { Role } from '../domain/offer.ts';

export function ensureHistory({ room, log }: History, next: readonly SignedPrice[]) {
  const previous = log.at(-1);
  const agreedPrefix = next[log.length - 1];
  if (previous && (!agreedPrefix || digest(room, previous) !== digest(room, agreedPrefix)))
    throw Object.assign(Error(), { status: 409 });
}
type Proposal = {
  role: Role;
  wallet: PriceMessage['wallet'];
  action: Action;
  price: string;
  now: number;
  nonce: string;
};
export function prepareProposal(
  { room, log }: History,
  { role, wallet, action, price, now, nonce }: Proposal,
): PriceMessage {
  const last = log.at(-1);
  if (!last && action !== 'offer') throw Error('Missing proposal');
  let units: string;
  try {
    units = action === 'offer' || action === 'counter' ? amount(price.trim()) : (last?.units ?? '');
  } catch {
    throw Error('Amount');
  }
  if (action === 'counter' && units === last?.units) throw Error('Same price');
  return {
    role,
    wallet,
    action,
    units,
    previous: last ? digest(room, last) : zeroHash,
    nonce,
    expiresAt: last?.expiresAt ?? now + lifetime - 5,
  };
}
