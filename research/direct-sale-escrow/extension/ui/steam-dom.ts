import { steamAccount, discussionRoom, type Offer, type Room } from '../domain/offer.ts';
import { sideSlots } from './price-panel.ts';
export function viewer() {
  return steamAccount(
    document.querySelector<HTMLElement>('.responsive_menu_user_area [data-miniprofile]')?.dataset
      .miniprofile,
  );
}
export function discussion(
  anchor: Element,
  offer: Offer,
  items: readonly (string | null)[],
): Room | undefined {
  const row = anchor.parentElement;
  if (!row) return;
  function column(side: string) {
    const avatars = row?.querySelectorAll<HTMLElement>(
      '.tradeoffer_items.' + side + ' .tradeoffer_avatar[data-miniprofile]',
    );
    return avatars?.length === 1 ? steamAccount(avatars[0]?.dataset.miniprofile) : undefined;
  }
  return discussionRoom(
    offer,
    { buyer: column('primary'), seller: column('secondary'), viewer: viewer() },
    items,
  );
}
export function itemSummary(row: Element, sent: boolean) {
  const lists = row.querySelectorAll('.tradeoffer_item_list');
  if (lists.length !== 2) return;
  const offered = lists.item(0).querySelectorAll('.trade_item').length;
  const requested = lists.item(1).querySelectorAll('.trade_item').length;
  return sent ? { give: offered, receive: requested } : { give: requested, receive: offered };
}
// Steam also opens its editor without a token for friends. Keep the token
// out of the view model, including when the URL is malformed.
export function tradePartner() {
  const params = new URLSearchParams(location.search);
  if (!params.has('partner') && !params.has('token')) return;
  const partners = params.getAll('partner');
  const tokens = params.getAll('token');
  if (
    partners.length !== 1 ||
    !partners[0] ||
    !/^[1-9]\d{0,9}$/.test(partners[0]) ||
    Number(partners[0]) > 0xffffffff ||
    tokens.length > 1 ||
    (tokens.length && !/^[A-Za-z0-9_-]+$/.test(tokens[0] ?? ''))
  )
    return null;
  return String(76561197960265728n + BigInt(partners[0]));
}

export function selection() {
  const give = sideSlots('your');
  const receive = sideSlots('their');
  const assets = Array.from(
    [...give, ...receive],
    (item) => /^item730_2_([1-9]\d{0,19})$/.exec(item.id)?.[1],
  );
  return { items: { give: give.length, receive: receive.length }, assets };
}
