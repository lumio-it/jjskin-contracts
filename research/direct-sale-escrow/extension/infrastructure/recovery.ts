// Keep the private Steam mapping off the public receipt URL and out of sync storage.
import { ethereumDeployment, pinnedReceipt } from '../domain/ethereum.ts';
import type { ReviewRecord } from './discussion-api.ts';
import { CheckoutError, recoveryData } from '../../tdx/replay/wallet-checkout.mjs';

const keyFor = (digest: string) => 'recovery:' + digest;

export async function saveRecovery(record: ReviewRecord) {
  const encoded = recoveryData(record);
  if (!encoded) return;
  const key = keyFor(record.order.digest);
  const local = chrome.storage.local;
  try {
    await local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    const existing = (await local.get(key))[key];
    if (existing === undefined) await local.set({ [key]: encoded });
    if ((await local.get(key))[key] !== encoded) throw Error();
  } catch {
    throw new CheckoutError('Could not save the recovery file. No wallet request was sent.');
  }
}

export async function savedRecovery(digest: string) {
  if (ethereumDeployment?.kind !== 'tdx' || !pinnedReceipt(digest)) return;
  const key = keyFor(digest);
  const encoded = (await chrome.storage.local.get(key))[key];
  return typeof encoded === 'string' ? encoded : undefined;
}
