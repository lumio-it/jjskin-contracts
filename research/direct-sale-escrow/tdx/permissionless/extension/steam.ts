// The offer page can open a review. It cannot provide payment parameters or wallet commands.
import { steamAccount } from '../../../extension/domain/offer.ts';
import { parseTradePage } from '../../../extension/domain/trade-page.ts';
declare const REVIEW_OFFER: { offer: string; buyer: string; seller: string; fork: boolean };
const { offer, buyer, seller, fork } = REVIEW_OFFER;
const action = document.createElement('button');
action.type = 'button';
action.className = 'jjskin-refund-review';
action.textContent = (fork ? 'Local test · ' : '') + 'Review 1.00 USDC · #' + offer;
function target() {
  const page = parseTradePage(location.href);
  const viewer = steamAccount(
    document.querySelector<HTMLElement>('.responsive_menu_user_area [data-miniprofile]')?.dataset
      .miniprofile,
  );
  if (!page || !viewer || (viewer !== buyer && viewer !== seller)) return;
  if (page.kind === 'detail')
    return page.id === offer ? document.querySelector('#trade_area .trade_confirm_box') : null;
  if (viewer !== (page.role === 'buyer' ? buyer : seller)) return;
  return document.querySelector('#tradeofferid_' + offer + ' > .tradeoffer_footer');
}
function render() {
  const anchor = target();
  if (!anchor) {
    action.remove();
    return;
  }
  if (action.parentElement !== anchor) anchor.prepend(action);
}
action.addEventListener('click', (event) => {
  if (!event.isTrusted || target() !== action.parentElement) return;
  event.preventDefault();
  event.stopPropagation();
  void chrome.runtime.sendMessage('review-r7:' + offer);
});
new MutationObserver(render).observe(document.body, {
  subtree: true,
  childList: true,
  attributes: true,
  attributeFilter: ['id', 'data-miniprofile'],
});
render();
