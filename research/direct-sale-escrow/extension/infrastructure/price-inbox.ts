import { current, epoch, keyFor, request, type Session } from './discussion-api.ts';
import type { Role, Room } from '../domain/offer.ts';

let cache: { token: string; until: number; pending: Promise<Map<string, number>> } | undefined;
async function inbox(auth: Session) {
  if (cache?.token === auth.token && cache.until > Date.now()) return cache.pending;
  const pending = request('inbox', {}, auth.token).then(({ rooms }) => {
    return new Map(rooms.map((x) => [x.room, x.deadline]));
  });
  cache = { token: auth.token, until: Date.now() + 8000, pending };
  return pending;
}
export async function findDiscussions(rooms: readonly Room[], role: Role) {
  if (!Array.isArray(rooms) || rooms.length > 128) return null;
  const auth = await current();
  if (!auth) return [];
  const eligible = rooms.filter((room) => room[role] === auth.account);
  if (!eligible.length) return [];
  const pending = await inbox(auth);
  const keys = await Promise.all(eligible.map(keyFor));
  return eligible
    .filter((_, i) => (pending.get(keys[i] ?? '') ?? 0) > epoch())
    .map((room) => room.offer);
}
export async function startDiscussion(input: Room, role: Role, tabId: number) {
  const { offer, buyer, seller, items } = input;
  const room = { offer, buyer, seller, items: [...items].sort() };
  const entry = { role, room, tabId, until: epoch() + 1800 };
  const tab = await chrome.tabs.create({ url: 'about:blank', active: false });
  if (tab.id === undefined) return false;
  const key = 'discuss:' + tab.id;
  try {
    await chrome.storage.session.set({ [key]: entry });
    await chrome.tabs.update(tab.id, { url: chrome.runtime.getURL('discuss.html'), active: true });
    return true;
  } catch (e) {
    await chrome.storage.session.remove(key);
    await chrome.tabs.remove(tab.id).catch(() => {});
    throw e;
  }
}
