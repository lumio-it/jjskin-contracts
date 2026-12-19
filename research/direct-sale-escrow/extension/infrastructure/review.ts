import { decideReview } from '../application/review.ts';
import type { Confirmation } from '../domain/receipt.ts';
import { reviewSchema } from './schemas.ts';

export async function review(tabId: number, command?: Confirmation) {
  const key = 'review:' + tabId;
  const result = reviewSchema.safeParse((await chrome.storage.session.get(key))[key]);
  if (!result.success) return null;
  const decision = decideReview(result.data, Date.now(), command);
  if (!decision) return null;
  switch (decision.kind) {
    case 'display':
      return decision.review;
    case 'open':
      await chrome.tabs.create({
        url: chrome.runtime.getURL('checkout.html#' + tabId + '/' + decision.digest),
      });
      return true;
    case 'confirm':
      await chrome.storage.session.set({ [key]: { ...result.data, confirmed: decision.command } });
      return true;
  }
}
