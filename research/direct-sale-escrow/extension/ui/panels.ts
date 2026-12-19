import { isId, type Offer } from '../domain/offer.ts';
import { element } from './dom.ts';
import { itemCount, type Panel, type OfferView } from './offer-view.ts';
import { discussion, viewer } from './steam-dom.ts';
import { offerClass, offerPrices } from './offer-prices.ts';
import { sideSlots } from './price-panel.ts';
import { marketplace, listingCheck } from './marketplace.ts';
import { createInbox } from './price-inbox.ts';

export function createPanels(desktop: MediaQueryList) {
  const panels = new Map<Element, Panel>();
  const inbox = createInbox(panels);
  const { discussions, addDiscussion } = inbox;
  // Only the full Steam editor has room for a third column.
  function placePanel(anchor: Element, node: HTMLDetailsElement, previous?: HTMLDetailsElement) {
    const column =
      desktop.matches &&
      !!anchor.closest('#mainContent.pagecontent > .trade_area > .trade_right > #trade_area') &&
      !!document.querySelector('#mainContent > .trade_area > .trade_left #inventory_box');
    const sameLayout = column === previous?.classList.contains('jjskin-column');
    if (node === previous && sameLayout) return;
    node.classList.toggle('jjskin-column', column);
    node.open = sameLayout && previous ? previous.open : column;
  }

  function row(label: string, value: string) {
    const line = document.createElement('div');
    line.append(element('dt', label), element('dd', value));
    return line;
  }

  function show(anchor: Element, view: OfferView, reset = false) {
    const rowItems =
      view.id && !view.order && anchor.parentElement && anchor.matches('.tradeoffer_footer')
        ? [
            ...anchor.parentElement.querySelectorAll<HTMLElement>(
              '.tradeoffer_item_list .trade_item',
            ),
          ]
        : [];
    const classes = rowItems.map(offerClass);
    const listPrices =
      classes.length > 0 && classes.length <= 100 && classes.every((value) => value !== null);
    const offer: Offer | undefined =
      view.id && view.items && view.sent !== undefined && !view.order
        ? { id: view.id, items: view.items, sent: view.sent }
        : undefined;
    const room = offer && discussion(anchor, offer, classes);
    const { assets } = view;
    const seller =
      view.id && !view.order && view.items?.give && !view.items.receive && assets?.length
        ? viewer()
        : undefined;
    const account = view.id && !view.order ? viewer() : undefined;
    const key = JSON.stringify([view, classes, room, account]);
    const previous = panels.get(anchor);
    const eligible = assets?.length && assets.every(isId) && new Set(assets).size === assets.length;
    const items = eligible ? [...sideSlots('your'), ...sideSlots('their')] : rowItems;
    if (
      !reset &&
      previous?.key === key &&
      previous.node === anchor.previousElementSibling &&
      items.length === previous.items.length &&
      items.every((item, i) => previous.items[i] === item)
    ) {
      placePanel(anchor, previous.node, previous.node);
      return;
    }

    const node = document.createElement('details');
    node.className = 'jjskin-p2p';
    node.lang = 'en';
    node.dir = 'ltr';
    placePanel(anchor, node, previous?.node);
    const summary = document.createElement('summary');
    const heading = document.createElement('span');
    heading.append(element('strong', view.title), element('small', view.reason));
    if (view.order?.summaryAmount) {
      const amount = element('span', ' · ' + view.order.summaryAmount);
      amount.className = 'jjskin-summary-amount';
      heading.firstElementChild?.append(amount);
    }
    if (view.warning || view.order?.warning) node.classList.add('jjskin-warning');
    if (view.id && !view.order) {
      const number = element('span', '#' + view.id);
      number.className = 'jjskin-offer-number';
      number.title = 'Steam offer #' + view.id;
      heading.append(number);
    }
    summary.append(heading);
    node.append(summary);

    const content = document.createElement('div');
    if (!view.order) content.className = 'jjskin-overview-panel';
    const priced =
      eligible &&
      !view.order &&
      items.length === assets.length &&
      items.every((item) => item.closest('.trade_slot'));
    if (view.order) {
      view.order.render(content);
    } else if (view.items && !priced && (view.items.give || view.items.receive)) {
      const counts = document.createElement('dl');
      counts.className = 'jjskin-counts';
      counts.append(
        row('You give', itemCount(view.items.give)),
        row('You receive', itemCount(view.items.receive)),
      );
      content.append(counts);
    }
    let priceView;
    if (priced || listPrices) {
      const total = element('span', 'JJSKIN reference');
      total.className = 'jjskin-total';
      total.append(element('b', '…'));
      summary.append(total);
      const prices = document.createElement('section');
      prices.className = 'jjskin-prices';
      content.append(prices);
      if (listPrices) {
        total.hidden = true;
        priceView = offerPrices(node, prices, rowItems, classes);
      }
    } else if (!view.order && view.items && !view.id) {
      const retry = document.createElement('div');
      retry.className = 'jjskin-retry';
      content.append(retry);
    }
    if (!view.order) content.append(element('p', view.message));
    if (!view.order && (view.partner || view.id || view.items?.receive)) {
      const references = document.createElement('dl');
      references.className = 'jjskin-refs';
      if (view.partner) references.append(row('Partner Steam ID', view.partner));
      if (
        view.items &&
        (view.sent || !view.id
          ? view.items.receive && !view.items.give
          : view.items.give && !view.items.receive)
      )
        references.append(row('Ethereum USDC', 'Checkout unavailable'));
      else if (view.id) references.append(row('Escrow', 'Quote unavailable'));
      if (references.childElementCount) content.append(references);
    }
    discussions.delete(anchor);
    if (room && offer) addDiscussion(anchor, content, heading, room, offer.sent);
    if (eligible && seller && view.id) {
      // Only the incoming row has both Steam identities and the active class list.
      const link = element('a', 'View in Incoming Offers');
      link.href = 'https://steamcommunity.com/my/tradeoffers/#tradeofferid_' + view.id;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.className = 'jjskin-incoming';
      content.append(link);
      listingCheck(content, { id: view.id, assets }, seller);
    }
    node.append(content);
    if (offer)
      marketplace(anchor, node, offer, account, {
        panels,
        inbox,
        reset: () => show(anchor, view, true),
      });
    const focused = previous?.node.contains(document.activeElement);
    previous?.dispose?.();
    previous?.node.remove();
    panels.set(anchor, { node, key, items, ...priceView });
    anchor.before(node);
    if (focused) summary.focus({ preventScroll: true });
  }

  function hide(anchor: Element) {
    discussions.delete(anchor);
    const previous = panels.get(anchor);
    previous?.dispose?.();
    previous?.node.remove();
    panels.delete(anchor);
  }

  return { panels, inbox, show, hide };
}
