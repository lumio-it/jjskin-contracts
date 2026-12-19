import { type ReferencePrice, totalCents } from '../domain/pricing.ts';
import { send } from '../infrastructure/messaging.ts';
import { isObject } from '../infrastructure/objects.ts';
import { validMarketName, exteriorGrade, classThumbnail, itemPreview } from './item-view.ts';
type PricedItem = {
  node: HTMLElement;
  name?: string | null;
  classId?: string;
  wear?: string | null;
  match?: ReferencePrice | null;
};
type SlotItem = ReturnType<typeof steamItem> & Pick<PricedItem, 'match'>;
type Side = { label: Element | null; items: SlotItem[] };
type PriceView = {
  panel: Element | null;
  box?: HTMLElement | null;
  entries: SlotItem[];
  sides: Side[];
};
// Advisory only. Never infer custody, order terms or a payment from this data.
const usd = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });
const price = (cents: number) => usd.format(cents / 100);

export function sideSlots(side: string) {
  return [
    ...document.querySelectorAll<HTMLElement>(
      '#' + side + '_slots .trade_slot .item, #' + side + '_slots_currency .item',
    ),
  ];
}

export const tilePrice = (match?: ReferencePrice | null) => (match ? price(match.cents) : 'N/A');

function steamItem(node: HTMLElement) {
  let name: string | null = null;
  let wear: string | null = null;
  let classId: string | undefined;
  const read = (event: Event) => {
    if (!(event instanceof CustomEvent) || !isObject(event.detail)) return;
    const detail: Record<string, unknown> = event.detail;
    const raw = detail?.name;
    if (!validMarketName(raw)) return;
    name = raw;
    if (typeof detail.classId === 'string') classId = detail.classId;
    const value = detail.wear;
    if (
      (typeof value === 'string' || typeof value === 'number') &&
      /^(?:0(?:\.\d+)?|1(?:\.0+)?)$/.test(String(value))
    )
      wear = Number(value).toFixed(6);
  };
  node.addEventListener('jjskin:item', read, { once: true });
  node.dispatchEvent(new Event('jjskin:read-item'));
  node.removeEventListener('jjskin:item', read);
  const grade = exteriorGrade(name);
  return {
    node,
    id: node.id,
    name,
    classId,
    grade,
    wear: grade ? wear : null,
    slot: node.closest<HTMLElement>('.trade_slot, .itemHolder') ?? node,
  };
}

function clearLabel({ slot, node }: SlotItem) {
  slot?.removeAttribute('data-jjskin-ask');
  node.removeAttribute('data-jjskin-grade');
  node.removeAttribute('data-jjskin-float');
}

const day = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  timeZone: 'UTC',
});
export function renderBreakdown(box: HTMLElement, entries: readonly PricedItem[]) {
  const list = document.createElement('dl');
  for (const { node, name, classId, match, wear } of entries) {
    const line = document.createElement('div');
    const term = document.createElement('dt');
    const tile = node.querySelector('img');
    const native = tile?.currentSrc || tile?.src;
    // Only use a native editor thumbnail on Steam. Other views derive the
    // image from the app and class, never an arbitrary URL supplied by the page.
    const src =
      !node.matches('.trade_item') &&
      name &&
      /^https:\/\/[a-z0-9.-]+\.steamstatic\.com\/economy\/image\/[\w/-]+$/i.test(native ?? '')
        ? native
        : classThumbnail(classId);
    const source =
      match?.historical && match.timestamp !== null
        ? 'Historical · ' + day.format(match.timestamp)
        : match
          ? 'Market ask'
          : null;
    itemPreview(term, { name, src, wear, source });
    const value = document.createElement('dd');
    value.hidden = Boolean(match && entries.length === 1);
    value.textContent = match ? price(match.cents) : 'Unavailable';
    line.append(term, value);
    list.append(line);
  }
  box.replaceChildren(list);
}

function totalFor(entries: readonly PricedItem[]) {
  const found = entries.filter((e) => e.match);
  if (found.length !== entries.length) return found.length + ' of ' + entries.length + ' priced';
  const cents = totalCents(entries.map((e) => e.match));
  return cents !== null ? price(cents) : 'Unavailable';
}

export function referenceTotal(entries: readonly PricedItem[], status?: string | null) {
  const value = status || totalFor(entries);
  return value.includes('$') ? value + ' USD' : value;
}

// A native heading can get replaced independently of the slot grid.
function headerTotal(side: string) {
  const header = document.querySelector('#trade_' + side + 's .offerheader h2');
  if (!header) return null;
  let label = header.querySelector<HTMLElement>(':scope > .jjskin-side');
  if (!label) {
    label = document.createElement('span');
    label.className = 'jjskin-side';
    label.lang = 'en';
    label.dir = 'ltr';
    label.title =
      'JJSKIN USD reference from active or historical listings. Traders agree on the USDC price separately.';
    label.setAttribute('aria-live', 'polite');
    header.prepend(label);
  }
  return label;
}

// Different pages of inventory can have different cache lifetimes.
export async function lookupItems(entries: readonly PricedItem[]) {
  const names = [...new Set(entries.map((e) => e.name).filter(validMarketName))];
  if (!names.length) throw Error('Missing names');
  const matches = new Map<string, ReferencePrice | null>();
  let expires = Infinity;
  for (let start = 0; start < names.length; start += 256) {
    const batch = names.slice(start, start + 256);
    const result = await send({ type: 'reference-prices', names: batch });
    if (
      !result ||
      !Number.isFinite(result.expires) ||
      result.expires <= Date.now() ||
      result.matches?.length !== batch.length
    )
      throw Error('Invalid references');
    expires = Math.min(expires, result.expires);
    batch.forEach((name, i) => matches.set(name, result.matches[i] ?? null));
  }
  return { expires, matches };
}

export function editorPrices() {
  let previous: PriceView | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  function refresh(active: Element | null, force = false) {
    if (!active) {
      clearTimeout(timer);
      previous?.entries.forEach(clearLabel);
      previous?.sides.forEach((side) => side.label?.remove());
      previous = undefined;
      return;
    }
    const panel = active.previousElementSibling;
    const box = panel?.querySelector<HTMLElement>('.jjskin-prices');
    const summary = panel?.querySelector('.jjskin-total b');
    const sides: Side[] = ['your', 'their'].map((side) => ({
      label: headerTotal(side),
      items: sideSlots(side).map(steamItem),
    }));
    const inventory: SlotItem[] = [
      ...document.querySelectorAll<HTMLElement>('#inventories .itemHolder .item[id^="item730_2_"]'),
    ]
      .filter((node) => node.getClientRects().length)
      .map(steamItem);
    const selected = sides.flatMap((s) => s.items);
    const entries = [...selected, ...inventory];
    const unique = new Set(selected.map((e) => e.id)).size === selected.length;
    const same = (entry: SlotItem, i: number) => {
      const old = previous?.entries[i];
      if (!old) return false;
      return (
        entry.node === old.node &&
        entry.slot === old.slot &&
        entry.name === old.name &&
        entry.classId === old.classId &&
        entry.wear === old.wear &&
        entry.id === old.id
      );
    };
    if (
      !force &&
      previous &&
      previous.panel === panel &&
      previous.box === box &&
      sides.every(
        (s, i) =>
          s.label === previous?.sides[i]?.label &&
          s.items.length === previous?.sides[i]?.items.length,
      ) &&
      entries.length === previous.entries.length &&
      entries.every(same)
    )
      return;

    clearTimeout(timer);
    previous?.entries.forEach(clearLabel);
    const snapshot = { panel, box, sides, entries };
    previous = snapshot;
    for (const { node, grade, wear } of entries) {
      if (grade) node.dataset.jjskinGrade = grade;
      if (wear) node.dataset.jjskinFloat = wear;
    }
    function totals(status?: string | null, prices?: Map<string, ReferencePrice | null>) {
      const priced = (items: SlotItem[]) =>
        items.map((entry) => ({ ...entry, match: entry.name ? prices?.get(entry.name) : null }));
      for (const { label, items } of sides) {
        if (!label) continue;
        const count = items.length;
        label.textContent = count
          ? count +
            (count === 1 ? ' item' : ' items') +
            ' · JJSKIN ' +
            (status || totalFor(priced(items)))
          : '0 items';
      }
      if (summary) summary.textContent = referenceTotal(priced(selected), status);
    }
    totals(unique ? '…' : 'Unavailable');
    panel?.querySelector('.jjskin-retry')?.replaceChildren();
    if (!entries.length) return;
    if (box) box.textContent = 'Checking JJSKIN prices…';
    function unavailable() {
      totals('Unavailable');
      for (const e of entries) e.slot?.removeAttribute('data-jjskin-ask');
      const target = box || panel?.querySelector('.jjskin-retry');
      if (!target) return;
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.textContent = 'Retry prices';
      retry.addEventListener('click', (event) => {
        if (event.isTrusted && snapshot === previous) refresh(active, true);
      });
      if (box && unique) {
        renderBreakdown(
          box,
          selected.map((entry) => ({ ...entry, match: null })),
        );
        box.append(retry);
      } else target.replaceChildren('JJSKIN prices unavailable. ', retry);
    }
    const priceable = unique ? entries : inventory;
    if (!priceable.length) return;
    timer = setTimeout(async () => {
      try {
        const { expires, matches } = await lookupItems(priceable);
        if (snapshot !== previous || !active.isConnected) return;
        if (
          snapshot.entries.some(
            (e) => !e.node.isConnected || e.id !== e.node.id || !e.slot?.contains(e.node),
          )
        )
          return;
        for (const entry of priceable) {
          entry.slot.dataset.jjskinAsk = tilePrice(entry.name ? matches.get(entry.name) : null);
        }
        totals(unique ? null : 'Unavailable', matches);
        if (box)
          renderBreakdown(
            box,
            selected.map((entry) => ({
              ...entry,
              match: entry.name ? matches.get(entry.name) : null,
            })),
          );
        timer = setTimeout(() => refresh(active, true), Math.max(0, expires - Date.now()));
      } catch {
        if (snapshot === previous) unavailable();
      }
    }, 120);
  }
  return refresh;
}
