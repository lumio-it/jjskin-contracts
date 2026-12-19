import { steamClass, isClass } from '../domain/offer.ts';
import { isObject } from '../infrastructure/objects.ts';
import { validMarketName } from './item-view.ts';
import { required } from './dom.ts';
import { tilePrice, referenceTotal, renderBreakdown, lookupItems } from './price-panel.ts';
// Sent and received rows have class references, not the editor's rgItem.
// Use Steam's public hover data only when the trader opens a single row.
// Never insert the response into the document or execute its JavaScript.
export function offerClass(node: HTMLElement) {
  const key = node.dataset.economyItem;
  return isClass(key) && !node.querySelector('.item_amount, .trade_item_amount') ? key : null;
}

async function publicClassName(key: string, signal: AbortSignal) {
  const match = steamClass.exec(key);
  if (!match) return null;
  const [, classId, instanceId] = match;
  if (!classId || !instanceId) return null;
  const response = await fetch(
    'https://steamcommunity.com/economy/itemclasshover/730/' +
      classId +
      '/' +
      instanceId +
      '?content_only=1&l=english',
    { credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal },
  );
  if (!response.ok) throw Error('Steam item unavailable');
  const html = await response.text();
  const parsed = /^\s*BuildHover\(\s*'economy_item_[a-f0-9]+',\s*(\{[^\r\n]+\})\s*\);\s*$/m.exec(
    html,
  );
  if (!parsed?.[1]) return null;
  const item: unknown = JSON.parse(parsed[1]);
  if (!isObject(item)) return null;
  const name = item.market_hash_name;
  if (
    String(item.appid) !== '730' ||
    item.classid !== classId ||
    item.instanceid !== instanceId ||
    item.is_currency !== 0 ||
    (item.amount !== undefined && String(item.amount) !== '1') ||
    !validMarketName(name)
  )
    return null;
  return name;
}

async function classNames(keys: readonly string[], signal: AbortSignal) {
  const distinct = [...new Set(keys)];
  const names: [string, string | null][] = [];
  // Bound concurrency and retain the other items if one Steam lookup fails.
  for (let start = 0; start < distinct.length; start += 3) {
    if (signal.aborted) break;
    names.push(
      ...(await Promise.all(
        distinct
          .slice(start, start + 3)
          .map(async (key): Promise<[string, string | null]> => [
            key,
            await publicClassName(key, signal).catch(() => null),
          ]),
      )),
    );
  }
  return names;
}

export function offerPrices(
  panel: HTMLDetailsElement,
  box: HTMLElement,
  nodes: HTMLElement[],
  keys: string[],
) {
  let preview: ReturnType<typeof classNames> | undefined;
  let current: AbortController | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const summary = required(panel.querySelector<HTMLElement>('.jjskin-total'));
  function clear() {
    clearTimeout(timer);
    current?.abort();
    preview = undefined;
    for (const node of nodes) node.removeAttribute('data-jjskin-ask');
    summary.hidden = true;
    box.replaceChildren();
  }

  async function refresh() {
    clear();
    if (!panel.open || !panel.isConnected || !panel.contains(box)) return;
    const controller = new AbortController();
    current = controller;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]);
    const valid = () =>
      !controller.signal.aborted &&
      panel.open &&
      panel.isConnected &&
      panel.contains(box) &&
      nodes.every((node, i) => node.isConnected && offerClass(node) === keys[i]);
    const total = required(summary.querySelector('b'));
    total.textContent = '…';
    summary.hidden = false;
    preview = classNames(keys, signal);
    const names = new Map(await preview);
    if (!valid()) return;
    const entries = nodes.map((node, i) => ({
      node,
      name: names.get(keys[i] ?? ''),
      classId: steamClass.exec(keys[i] ?? '')?.[1],
    }));
    try {
      const { matches, expires } = await lookupItems(entries);
      if (!valid()) return;
      const priced = entries.map((entry) => ({ ...entry, match: matches.get(entry.name ?? '') }));
      for (const entry of priced) entry.node.dataset.jjskinAsk = tilePrice(entry.match);
      total.textContent = referenceTotal(priced);
      renderBreakdown(box, priced);
      timer = setTimeout(refresh, Math.max(0, expires - Date.now()));
    } catch {
      if (!valid()) return;
      total.textContent = 'Unavailable';
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.textContent = 'Retry prices';
      retry.addEventListener('click', (event) => {
        if (event.isTrusted && valid()) refresh();
      });
      renderBreakdown(box, entries);
      box.append(retry);
    }
  }
  panel.addEventListener('toggle', refresh);
  return {
    preview: async () => (await preview) ?? [],
    dispose() {
      panel.removeEventListener('toggle', refresh);
      clear();
    },
  };
}
