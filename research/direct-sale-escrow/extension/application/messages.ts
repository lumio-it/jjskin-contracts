import type { Lookup, Room, AccountProblem } from '../domain/offer.ts';
import type { Confirmation, Review } from '../domain/receipt.ts';
import type { PriceResult } from '../domain/pricing.ts';

export type Listings =
  AccountProblem | { status: 'checked'; active: number; reserved: number; total: number };
type Operations = {
  'marketplace-order': [{ id: string; viewer?: string }, Lookup];
  listings: [{ id: string; assets: readonly string[]; seller: string }, Listings];
  'reference-prices': [{ names: readonly (string | null)[] }, PriceResult];
  discuss: [{ room: Room }, boolean];
  inbox: [{ rooms: readonly Room[] }, string[]];
  review: [unknown, Review];
  confirm: [{ command: Confirmation }, boolean];
};
export type Operation = keyof Operations;
export type Request<K extends Operation = Operation> = {
  [P in K]: { type: P } & Operations[P][0];
}[K];
export type Reply<K extends Operation> = Operations[K][1] | null;
export type TabUpdate =
  | { type: 'check-discussion' | 'discussion-items'; room: Room }
  | { type: 'discussion-availability'; room: Room; available: boolean }
  | { type: 'discussion-updated' }
  | { type: 'receipt-updated'; digest: string };
