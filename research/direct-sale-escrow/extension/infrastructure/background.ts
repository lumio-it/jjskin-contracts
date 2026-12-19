import { priceLookup } from './prices.ts';
import { lookupForViewer, marketplaceOrder, sellerListings } from './marketplace.ts';
import { findDiscussions, startDiscussion } from './price-inbox.ts';
import { review } from './review.ts';
import { requestSchema } from './schemas.ts';
import type { Request, Reply, Operation } from '../application/messages.ts';
import { parseTradePage, type TradePage } from '../domain/trade-page.ts';

export function registerWorker() {
  const prices = priceLookup();
  async function dispatch(
    message: Request,
    page: TradePage,
    tabId: number,
  ): Promise<Reply<Operation>> {
    switch (message.type) {
      case 'discuss':
        return page.kind === 'list' && startDiscussion(message.room, page.role, tabId);
      case 'inbox':
        return page.kind === 'list' ? findDiscussions(message.rooms, page.role) : null;
      case 'listings':
        return page.kind === 'detail' && page.id === message.id
          ? sellerListings(message.assets, message.seller)
          : null;
      case 'reference-prices':
        return prices([...message.names]);
      case 'marketplace-order':
        if (page.kind !== 'list' && page.id !== message.id) return null;
        return message.viewer
          ? lookupForViewer(message.id, message.viewer)
          : marketplaceOrder(message.id);
      case 'review':
        return review(tabId);
      case 'confirm':
        return navigator.locks.request('review:' + tabId, () => review(tabId, message.command));
    }
  }
  chrome.tabs.onRemoved.addListener((id) => {
    void chrome.storage.session.remove(['review:' + id, 'discuss:' + id]);
  });
  chrome.runtime.onMessage.addListener((input: unknown, sender, reply) => {
    const tabId = sender.tab?.id;
    if (
      sender.id !== chrome.runtime.id ||
      sender.frameId !== 0 ||
      tabId === undefined ||
      !sender.url
    )
      return false;
    const page = parseTradePage(sender.url);
    if (!page) return false;
    const message = requestSchema.safeParse(input);
    if (!message.success) return false;
    void dispatch(message.data, page, tabId).then(reply, () => reply(null));
    return true;
  });
}
