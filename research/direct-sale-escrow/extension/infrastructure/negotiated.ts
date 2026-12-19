import { agreement, matchAgreement } from '../../exchange/agreement.mjs';
import { current, request, type Signature } from './discussion-api.ts';
import type { Role } from '../domain/offer.ts';
import type { History } from '../domain/discussion.ts';

export async function quoteFor(history: History, role: Role, signed: Signature | null = null) {
  const auth = await current();
  const { room, nonce } = await agreement(history);
  if (!auth || room[role] !== auth.account) throw Error('Account mismatch');
  const result = await request('checkout', { room, nonce, signed }, auth.token);
  if (result.state === 'review') {
    await matchAgreement(history, result.record, role);
    if (signed) throw Error('Quote not shared');
  } else if (!['waiting', 'signed'].includes(result.state)) throw Error('Invalid checkout');
  if ((await current())?.token !== auth.token) throw Error('Account mismatch');
  return result;
}
