import { isId, type Offer } from '../domain/offer.ts';
import { parseTradePage } from '../domain/trade-page.ts';
import { send } from '../infrastructure/messaging.ts';
import { isTabUpdate } from '../infrastructure/tab-update.ts';
import { tradePartner, itemSummary, selection } from './steam-dom.ts';
import { itemCount } from './offer-view.ts';
import { localReview } from './review.ts';
import type { PresentReview } from './receipt-view.ts';
import { editorPrices } from './price-panel.ts';
import { createPanels } from './panels.ts';

// Page text is untrusted. Only display hints, never an authorization to trade.
export function installSteamHints() {
  const first = parseTradePage(location.href);
  if (!first) return () => {};
  const desktop = matchMedia('(min-width: 1280px)');
  const { panels, show, hide, inbox } = createPanels(desktop);
  const refreshPrices = editorPrices();
  let reviewOrder: PresentReview | undefined;
  function draft(anchor: Element) {
    const partner = tradePartner();
    if (partner === null) {
      show(anchor, {
        title: 'Check the trade link',
        reason: 'JJSKIN can’t read a unique Steam partner from this link.',
        message: 'Ask the seller for their original Steam trade URL before continuing.',
        warning: true,
      });
      return;
    }
    const { items, assets } = selection();
    if (items.give) {
      show(anchor, {
        partner,
        items,
        assets: items.receive ? undefined : assets,
        title: items.receive ? 'Steam swap' : 'You give ' + itemCount(items.give),
        reason: items.receive ? 'Compare both sides in Steam' : 'No payment verified',
        message: items.receive
          ? 'This swap has no USDC checkout. Leave your side empty to request items from the seller.'
          : 'You receive nothing on Steam. No escrow deposit has been verified.',
        warning: !items.receive,
      });
      return;
    }
    const order = reviewOrder?.({ draft: true, partner, items, assets });
    if (order)
      return show(anchor, {
        title: order.title,
        reason: order.reason,
        order,
        assets: order.warning ? undefined : assets,
      });
    show(anchor, {
      partner,
      items,
      assets,
      title: items.receive ? 'Requesting ' + itemCount(items.receive) : 'Trade with JJSKIN',
      reason: items.receive ? 'Escrow unverified' : 'Select the items you want from the seller.',
      message: items.receive
        ? 'Send the request, then discuss a price in Sent Offers. No message needed.'
        : 'No message needed.',
    });
  }

  function existingOffer(
    anchor: Element,
    {
      id,
      sent,
      inactive,
      items,
      assets,
    }: Offer & { inactive: boolean; assets?: (string | undefined)[] },
  ) {
    // The isolated worker supplies verified terms for this tab only.
    const order = reviewOrder?.({ id, sent, inactive, items, assets });
    if (order)
      return show(anchor, {
        title: order.title,
        reason: order.reason,
        order,
        assets: order.warning ? undefined : assets,
      });
    if (inactive) return hide(anchor);
    if (items && (sent ? items.give && !items.receive : items.receive && !items.give)) {
      return show(anchor, {
        title: 'One-way Steam offer',
        reason: 'Marketplace order unverified',
        message: 'Check the offer number and items in My trades.',
        id,
        sent,
        items,
      });
    }
    if (sent) {
      show(anchor, {
        title: 'Offer sent',
        reason: 'Escrow unverified',
        message: 'Keep the offer pending. Never pay the seller directly.',
        id,
        sent,
        items,
      });
    } else {
      show(anchor, {
        title: 'Do not accept yet',
        reason: 'Escrow unverified',
        message:
          'No deposit verified. Check the full amount, offer ID and payout wallet before accepting.',
        id,
        sent,
        items,
        assets: items?.give && !items.receive ? assets : undefined,
        warning: true,
      });
    }
  }

  function offerList(sent: boolean) {
    for (const row of document.querySelectorAll('.tradeoffer')) {
      const footer = row.querySelector(':scope > .tradeoffer_footer');
      if (!footer) continue;
      const id = /^tradeofferid_([1-9]\d{0,19})$/.exec(row.id)?.[1];
      const items = itemSummary(row, sent);
      const inactive = !!row.querySelector('.tradeoffer_items_ctn.inactive');
      // Avoid adding a payment prompt to ordinary trades or the entire history.
      if (
        !isId(id) ||
        !items ||
        Boolean(items.give) === Boolean(items.receive) ||
        (inactive && !reviewOrder)
      ) {
        hide(footer);
        continue;
      }
      existingOffer(footer, { id, sent, inactive, items });
    }
  }

  function render() {
    const page = parseTradePage(location.href);
    const offers = page?.kind === 'list';
    const box =
      page?.kind === 'detail' ? document.querySelector('#trade_area .trade_confirm_box') : null;
    for (const anchor of panels.keys()) {
      const valid = offers ? anchor.matches('.tradeoffer > .tradeoffer_footer') : anchor === box;
      if (!valid || !anchor.isConnected) hide(anchor);
    }
    // Steam may replace a whole row with a clone, including the previous hint.
    for (const node of document.querySelectorAll('details.jjskin-p2p')) {
      if (!node.nextElementSibling || panels.get(node.nextElementSibling)?.node !== node)
        node.remove();
    }
    if (offers) offerList(page.role === 'buyer');
    if (box && page?.kind === 'detail') {
      if (page.id === 'new') draft(box);
      else existingOffer(box, { id: page.id, sent: false, inactive: false, ...selection() });
    }
    refreshPrices(box && panels.has(box) ? box : null);
  }

  let queued: number | undefined;
  let disposed = false;
  function schedule() {
    if (queued !== undefined || disposed) return;
    queued = requestAnimationFrame(() => {
      queued = undefined;
      render();
    });
  }
  const observer = new MutationObserver(schedule);
  observer.observe(document.body, {
    subtree: true,
    childList: true,
    attributes: true,
    attributeFilter: ['id', 'class', 'style', 'hidden', 'data-economy-item', 'data-miniprofile'],
  });
  window.addEventListener('popstate', schedule);
  desktop.addEventListener('change', schedule);
  // Price tags and unverified guidance remain available during a cold
  // worker start. A missing or failed review never enables checkout.
  render();
  let receiptTimer: ReturnType<typeof setTimeout> | undefined;
  let activeDigest: string | undefined;
  function refreshReview() {
    return send({ type: 'review' }).then(
      (order) => {
        if (disposed || !order) return;
        if (order.chainId === 23295 || order.chainId === 1) {
          const remaining = order.expires - Date.now();
          if (!(remaining > 0 && remaining <= 300000)) return;
          activeDigest = order.digest;
          clearTimeout(receiptTimer);
          receiptTimer = setTimeout(() => {
            activeDigest = undefined;
            reviewOrder = undefined;
            render();
          }, remaining);
        }
        reviewOrder = localReview(order, (command) =>
          send({ type: 'confirm', command }).catch(() => false),
        );
        render();
      },
      () => {},
    );
  }
  const timer = first.kind === 'list' ? setInterval(inbox.syncInbox, 15000) : undefined;
  if (timer !== undefined) document.addEventListener('visibilitychange', inbox.syncInbox);
  const onMessage: Parameters<typeof chrome.runtime.onMessage.addListener>[0] = (
    input: unknown,
    sender,
    reply,
  ) => {
    if (sender.id !== chrome.runtime.id) return false;
    if (!isTabUpdate(input)) return false;
    const message = input;
    if (message.type !== 'receipt-updated') return inbox.handle(message, reply);
    if (activeDigest && activeDigest === message.digest) void refreshReview();
    return false;
  };
  chrome.runtime.onMessage.addListener(onMessage);
  void refreshReview();
  return () => {
    disposed = true;
    if (queued !== undefined) cancelAnimationFrame(queued);
    observer.disconnect();
    chrome.runtime.onMessage.removeListener(onMessage);
    desktop.removeEventListener('change', schedule);
    window.removeEventListener('popstate', schedule);
    document.removeEventListener('visibilitychange', inbox.syncInbox);
    clearInterval(timer);
    clearTimeout(receiptTimer);
    inbox.dispose();
    for (const anchor of panels.keys()) hide(anchor);
    refreshPrices(null);
  };
}
