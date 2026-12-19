import type { TabUpdate } from '../application/messages.ts';
import { isAccount, isClass, isId, type Room } from '../domain/offer.ts';
import { isObject } from './objects.ts';

// Shared with the service worker. No schema runtime on Steam.
export function isRoom(value: unknown): value is Room {
  if (!isObject(value) || Object.keys(value).length !== 4) return false;
  const { buyer, seller, items, offer } = value;
  return (
    isId(offer) &&
    isAccount(buyer) &&
    isAccount(seller) &&
    buyer !== seller &&
    Array.isArray(items) &&
    items.length > 0 &&
    items.length <= 64 &&
    items.every(isClass)
  );
}
export function isTabUpdate(value: unknown): value is TabUpdate {
  if (!isObject(value)) return false;
  const count = Object.keys(value).length;
  switch (value.type) {
    case 'discussion-updated':
      return count === 1;
    case 'receipt-updated':
      return (
        count === 2 && typeof value.digest === 'string' && /^0x[a-f0-9]{64}$/i.test(value.digest)
      );
    case 'check-discussion':
    case 'discussion-items':
      return count === 2 && isRoom(value.room);
    case 'discussion-availability':
      return count === 3 && typeof value.available === 'boolean' && isRoom(value.room);
    default:
      return false;
  }
}
