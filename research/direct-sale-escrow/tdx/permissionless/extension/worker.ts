import { parseTradePage } from '../../../extension/domain/trade-page.ts';
declare const REVIEW_ID: string;
// Steam may remove the row as soon as the buyer cancels the request.
const openReview = () => chrome.tabs.create({ url: chrome.runtime.getURL('r7.html') });
chrome.action.onClicked.addListener(() => void openReview());
chrome.runtime.onMessage.addListener((message: unknown, sender) => {
  if (
    sender.id !== chrome.runtime.id ||
    sender.frameId !== 0 ||
    sender.tab?.id === undefined ||
    !sender.url ||
    message !== 'review-r7:' + REVIEW_ID
  )
    return false;
  const page = parseTradePage(sender.url);
  if (page && (page.kind === 'list' || page.id === REVIEW_ID)) void openReview();
  return false;
});
