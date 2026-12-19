import type { ItemCounts, Room } from '../domain/offer.ts';
import type { ReviewView } from './receipt-view.ts';
import type { offerPrices } from './offer-prices.ts';
export type OfferView = {
  title: string;
  reason: string;
  order?: ReviewView;
  warning?: boolean;
  message?: string;
  id?: string;
  sent?: boolean;
  partner?: string;
  items?: ItemCounts;
  assets?: (string | undefined)[];
};
export type Panel = {
  node: HTMLDetailsElement;
  key: string;
  items: HTMLElement[];
} & Partial<ReturnType<typeof offerPrices>>;
export type DiscussionRow = {
  room: Room;
  button: HTMLButtonElement;
  badge: HTMLElement;
  anchor: Element;
  sent: boolean;
  unavailable: boolean;
  allowed: boolean;
};
export function itemCount(n: number) {
  return n === 1 ? '1 item' : n + ' items';
}
