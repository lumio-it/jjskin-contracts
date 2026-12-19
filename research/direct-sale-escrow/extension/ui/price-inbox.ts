import { element } from './dom.ts';
import { send } from '../infrastructure/messaging.ts';
import { parseTradePage } from '../domain/trade-page.ts';
import { sameRoom, type Room } from '../domain/offer.ts';
import type { TabUpdate } from '../application/messages.ts';
import { discussion, itemSummary } from './steam-dom.ts';
import { offerClass } from './offer-prices.ts';
import type { Panel, DiscussionRow } from './offer-view.ts';

export function createInbox(panels: ReadonlyMap<Element, Panel>) {
  const discussions = new Map<Element, DiscussionRow>();
  let inboxTimer: ReturnType<typeof setTimeout> | undefined;
  function currentRow(record: DiscussionRow) {
    const { anchor, room, button } = record;
    if (!button.isConnected || panels.get(anchor)?.node !== anchor.previousElementSibling)
      return false;
    const row = anchor.parentElement;
    const route = parseTradePage(location.href);
    if (
      !row ||
      route?.kind !== 'list' ||
      row.id !== 'tradeofferid_' + room.offer ||
      row.querySelector('.tradeoffer_items_ctn.inactive')
    )
      return false;
    const sent = route.role === 'buyer';
    const items = itemSummary(row, sent);
    if (!items || sent !== record.sent) return false;
    const classes = [...row.querySelectorAll<HTMLElement>('.tradeoffer_item_list .trade_item')].map(
      offerClass,
    );
    return sameRoom(discussion(anchor, { id: room.offer, sent, items }, classes), room);
  }
  async function syncInbox() {
    if (document.hidden || !discussions.size) return;
    const records = [...discussions.values()].filter(currentRow);
    for (let i = 0; i < records.length; i += 128) {
      const batch = records.slice(i, i + 128);
      const offers = await send({ type: 'inbox', rooms: batch.map((r) => r.room) }).catch(
        () => null,
      );
      for (const record of batch) {
        if (!currentRow(record)) continue;
        const present = offers?.includes(record.room.offer);
        if (record.badge.hidden === Boolean(present)) record.badge.hidden = !present;
        if (record.unavailable) continue;
        const label = present ? 'Review price' : record.sent ? 'Discuss price' : 'Check P2P price';
        if (record.button.textContent !== label) record.button.textContent = label;
      }
    }
  }
  function addDiscussion(
    anchor: Element,
    content: HTMLElement,
    heading: HTMLElement,
    room: Room,
    sent: boolean,
  ) {
    const button = element('button', sent ? 'Discuss price' : 'Check P2P price');
    button.type = 'button';
    button.className = 'jjskin-discuss';
    button.hidden = true;
    const badge = element('span', 'P2P discussion');
    badge.className = 'jjskin-discussion';
    badge.hidden = true;
    heading.append(badge);
    content.append(button);
    const record = { room, button, badge, anchor, sent, unavailable: false, allowed: false };
    discussions.set(anchor, record);
    clearTimeout(inboxTimer);
    inboxTimer = setTimeout(syncInbox, 150);
    button.addEventListener('click', async (event) => {
      if (!event.isTrusted || !record.allowed || button.disabled || !currentRow(record)) return;
      button.disabled = true;
      const ok = await send({ type: 'discuss', room }).catch(() => false);
      if (!ok) button.textContent = 'Reload this offer';
      button.disabled = false;
    });
  }
  function handle(
    message: Exclude<TabUpdate, { type: 'receipt-updated' }>,
    reply: (value: unknown) => void,
  ): boolean {
    if (message.type === 'discussion-updated') {
      void syncInbox();
      return false;
    }
    const record = [...discussions.values()].find(
      (r) => currentRow(r) && sameRoom(r.room, message.room),
    );
    if (!record?.allowed || message.type === 'check-discussion') {
      reply(Boolean(record?.allowed));
      return false;
    }
    if (message.type === 'discussion-availability') {
      record.unavailable = message.available === false;
      record.button.classList.toggle('jjskin-offline', record.unavailable);
      if (record.unavailable) record.button.textContent = 'Price service unavailable · Retry';
      else void syncInbox();
      reply(true);
      return false;
    }
    // The extension asks separately for display names. Only the original room
    // and signed log participate in matching a price to a Steam request.
    const preview = panels.get(record.anchor)?.preview;
    if (!preview) return false;
    preview().then(
      (names) => reply(currentRow(record) ? names : null),
      () => reply(null),
    );
    return true;
  }
  return {
    handle,
    addDiscussion,
    syncInbox,
    currentRow,
    discussions,
    dispose() {
      clearTimeout(inboxTimer);
      discussions.clear();
    },
  };
}
export type Inbox = ReturnType<typeof createInbox>;
