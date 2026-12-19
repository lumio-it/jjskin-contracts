import { element, required } from './dom.ts';
import { send } from '../infrastructure/messaging.ts';
import { routeOffer, type Offer } from '../domain/offer.ts';
import { viewer, selection } from './steam-dom.ts';
import type { Panel } from './offer-view.ts';
import type { Inbox } from './price-inbox.ts';
type Context = { panels: ReadonlyMap<Element, Panel>; inbox: Inbox; reset: () => void };
const warnings = {
  'wrong-account': 'Use the same Steam account on JJSKIN.',
  unknown: 'No unique order matches this offer.',
  signin: 'Sign in to JJSKIN.',
  unavailable: 'Order status unavailable.',
  mismatch: 'The offer direction or item count differs.',
};
export function marketplace(
  anchor: Element,
  panel: HTMLDetailsElement,
  view: Offer,
  account: string | undefined,
  context: Context,
) {
  const {
    panels,
    inbox: { discussions, currentRow },
  } = context;
  const summary = required(panel.querySelector('summary'));
  const heading = required(summary.firstElementChild);
  const content = required(summary.nextElementSibling);
  const discussion = discussions.get(anchor);
  const automatic = !!account && anchor.matches('.tradeoffer_footer');
  const group = element('div', '');
  group.className = 'jjskin-market';
  const button = element('button', 'Check JJSKIN order');
  button.type = 'button';
  const status = element('span', '');
  status.setAttribute('aria-live', 'polite');
  const link = element('a', 'Open my trades');
  link.href = 'https://jjskin.com/trades';
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  group.append(button, link, status);
  content.append(group);
  const valid = () =>
    button.isConnected &&
    panels.get(anchor)?.node === panel &&
    panel.nextElementSibling === anchor &&
    viewer() === account &&
    (!discussion || currentRow(discussion));
  const allowDiscussion = (allowed: boolean) => {
    if (!discussion) return;
    discussion.button.hidden = !allowed;
    discussion.allowed = allowed;
  };
  async function lookup() {
    if (!valid() || button.disabled) return;
    allowDiscussion(false);
    button.disabled = true;
    button.hidden = true;
    status.textContent = 'Checking offer #' + view.id + '…';
    const record = await send({ type: 'marketplace-order', id: view.id, viewer: account }).catch(
      () => null,
    );
    if (!valid()) return;
    button.disabled = false;
    button.hidden = false;
    const fail = (reason: string) => {
      if (automatic) button.textContent = 'Retry order check';
      status.textContent = reason + ' Check My trades before taking action.';
    };
    // A discussion is non-binding. A missing or ambiguous match can never
    // authorize a deposit. No raw order or inbox data is persisted here.
    const decision = routeOffer(view, record ?? { status: 'unavailable' }, discussion?.room);
    if (decision.kind === 'blocked') return fail(warnings[decision.reason]);
    if (decision.kind === 'discuss') {
      allowDiscussion(true);
      button.hidden = true;
      status.textContent =
        decision.reason === 'signin'
          ? 'Sign in to JJSKIN to check marketplace orders.'
          : 'No unique marketplace match. Check My trades before paying.';
      return;
    }
    const buyer = decision.order.role === 'buyer';
    const label = decision.order.state.toLowerCase().replaceAll('_', ' ');
    panel.classList.remove('jjskin-warning');
    heading.replaceChildren(
      element('strong', 'JJSKIN marketplace'),
      element(
        'small',
        '#' +
          view.id +
          ' · ' +
          (buyer ? 'Buyer' : 'Seller') +
          ' · ' +
          label.charAt(0).toUpperCase() +
          label.slice(1),
      ),
    );
    const explanation = element(
      'p',
      'This offer belongs to an existing marketplace order. Manage it in My trades. No separate escrow payment is needed.',
    );
    discussions.delete(anchor);
    panels.get(anchor)?.dispose?.();
    content.replaceChildren(explanation, link);
    panel.querySelector('.jjskin-total')?.remove();
    if (automatic) {
      // A positive match belongs to this expansion. Rebuild the neutral
      // summary on close so the next click checks the current account.
      // Browsers may coalesce two fast keyboard toggles into one event.
      const observer = new MutationObserver(reset);
      function reset() {
        if (panel.open) return;
        observer.disconnect();
        if (panels.get(anchor)?.node === panel) context.reset();
      }
      if (panel.open) observer.observe(panel, { attributes: true, attributeFilter: ['open'] });
      else reset();
    }
  }
  button.hidden = automatic && !panel.open;
  button.addEventListener('click', (event) => {
    if (event.isTrusted) void lookup();
  });
  // Only a user opening this summary can trigger an automatic check. Steam
  // may clone rows, toggle details or restore an open panel by itself.
  if (automatic)
    summary.addEventListener('click', (event) => {
      if (event.isTrusted && !panel.open) void lookup();
    });
}

export function listingCheck(
  content: HTMLElement,
  view: { id: string; assets: string[] },
  seller: string,
) {
  const group = element('div', '');
  group.className = 'jjskin-market';
  const button = element('button', 'Check my listings');
  button.type = 'button';
  const status = element('span', '');
  status.setAttribute('aria-live', 'polite');
  group.append(button, status);
  content.append(group);
  button.addEventListener('click', async (event) => {
    if (!event.isTrusted || !button.isConnected || button.disabled) return;
    button.disabled = true;
    status.textContent = 'Checking exact items…';
    const result = await send({ type: 'listings', assets: view.assets, id: view.id, seller }).catch(
      () => null,
    );
    button.disabled = false;
    if (!button.isConnected) return;
    if (viewer() !== seller || JSON.stringify(selection().assets) !== JSON.stringify(view.assets)) {
      status.textContent = 'Selection changed. Recheck this offer.';
      return;
    }
    status.textContent =
      result?.status === 'checked'
        ? result.active +
          ' listed · ' +
          result.reserved +
          ' reserved · ' +
          result.total +
          ' checked on JJSKIN.' +
          (result.active || result.reserved
            ? ' Review these items in My trades before proceeding.'
            : ' No payment verified.')
        : result?.status === 'signin'
          ? 'Sign in to JJSKIN to check your listings.'
          : result?.status === 'wrong-account'
            ? 'Use the same Steam account on JJSKIN.'
            : 'Listing status unavailable.';
  });
}
