import { isId, type Role } from './offer.ts';
export type TradePage = { kind: 'list'; role: Role } | { kind: 'detail'; id: string };
export function parseTradePage(raw: string): TradePage | undefined {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  if (url.origin !== 'https://steamcommunity.com') return;
  const list = /^\/(?:my|profiles\/\d+|id\/[^/]+)\/tradeoffers(?:\/(sent))?\/?$/.exec(url.pathname);
  if (list) return { kind: 'list', role: list[1] ? 'buyer' : 'seller' };
  const id = /^\/tradeoffer\/([^/]+)\/?$/.exec(url.pathname)?.[1];
  if (id === 'new' || isId(id)) return { kind: 'detail', id };
  return undefined;
}
