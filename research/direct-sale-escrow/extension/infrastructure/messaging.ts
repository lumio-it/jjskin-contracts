import type { Reply, Request, TabUpdate } from '../application/messages.ts';

export function send<M extends Request>(message: M): Promise<Reply<M['type']>> {
  return chrome.runtime.sendMessage<M, Reply<M['type']>>(message);
}
export function notify(tabId: number, message: TabUpdate): Promise<unknown> {
  return chrome.tabs.sendMessage<TabUpdate, unknown>(tabId, message);
}
