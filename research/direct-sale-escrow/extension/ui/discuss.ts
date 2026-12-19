import {
  renderDiscussion,
  input,
  status,
  updatePriceLabel,
  showItems,
  signerLabel,
  type Command,
} from './discussion-view.ts';
import { byId } from './dom.ts';
import { sameRoom } from '../domain/offer.ts';
import { ensureHistory, prepareProposal } from '../application/negotiate.ts';
import { isObject } from '../infrastructure/objects.ts';
import { discussionSchema, reviewSchema } from '../infrastructure/schemas.ts';
import { notify } from '../infrastructure/messaging.ts';
import { signAndPublish } from '../application/sign-price.ts';
import { connectAccount, createProvider } from '../infrastructure/provider.ts';
import type { Discussion, Action, SignedPrice } from '../domain/discussion.ts';
import type { StreamProvider } from '@metamask/providers';
import { quoteFor } from '../infrastructure/negotiated.ts';
import { createWalletClient, custom, type Address } from 'viem';
import { verifyLog } from '../../exchange/protocol.mjs';
import {
  type Session,
  current,
  checkAvailability,
  signIn,
  request,
  epoch,
  random,
  keyFor,
} from '../infrastructure/discussion-api.ts';

const session = chrome.storage.session;
let key: string, roomKey: string;
let context: Discussion;
let auth: Session | null = null;
let provider: StreamProvider | null = null;
let selected: Address | null = null;
let log: SignedPrice[] = [];
let busy = false,
  ready = false,
  available = false,
  checkout = false,
  counter = false,
  expired = false;
let poll: ReturnType<typeof setInterval> | undefined;
function render() {
  if (expired) return;
  renderDiscussion(
    { context, log, auth: Boolean(auth), selected, ready, available, checkout, counter },
    {
      run,
      connect,
      reviewPrice,
      checkService,
      send,
      async signIn() {
        auth = await signIn(context.room[context.role]);
        await refresh();
      },
      setCounter(value) {
        counter = value;
        render();
      },
    },
  );
}
function stop(reason: string) {
  clearInterval(poll);
  expired = true;
  byId('buttons').replaceChildren();
  byId('price').hidden = true;
  byId('refresh').hidden = true;
  byId('deal').hidden = true;
  byId('proposal').hidden = true;
  byId('safety').hidden = true;
  byId('disconnect').hidden = true;
  status(reason, true);
}
function reportAvailability(value: boolean) {
  available = value;
  notify(context.tabId, {
    type: 'discussion-availability',
    room: context.room,
    available,
  }).catch(() => {});
}
async function checkService() {
  status('Checking the price service…');
  await active();
  await checkAvailability();
  reportAvailability(true);
  render();
}
async function active() {
  const saved = discussionSchema.parse((await session.get(key))[key]);
  if (
    saved.until <= epoch() ||
    saved.tabId !== context.tabId ||
    saved.role !== context.role ||
    !sameRoom(saved.room, context.room)
  )
    throw Error();
  const response = await notify(context.tabId, {
    type: 'check-discussion',
    room: context.room,
  });
  if (response !== true) throw Error();
}
function problem(error: Record<string, unknown>) {
  if (error.status === 409) return 'The price changed. Refresh and review it again.';
  if (error.status === 401) return 'Steam sign-in expired. Sign in again.';
  if (error.status === 429) return 'Too many requests. Wait a moment, then refresh.';
  if (error.code === 4001) return 'Signature declined. Refresh to continue.';
  switch (error.message) {
    case 'Amount':
      return 'Enter a positive USDC amount with up to six decimals.';
    case 'Wallet':
      return 'Unlock MetaMask on Ethereum and connect the correct wallet.';
    case 'Same price':
      return 'Enter a different price or go back to agree.';
    case 'Account mismatch':
      return 'Sign in with the Steam account shown for your role.';
    default:
      return 'Could not verify this discussion. Check the service and reopen the active offer in Steam.';
  }
}
async function run(fn: Command) {
  if (busy || expired) return;
  busy = true;
  for (const button of document.querySelectorAll('button')) button.disabled = true;
  try {
    await fn();
  } catch (caught) {
    const error = isObject(caught) ? caught : {};
    if (error.message === 'Price service unavailable') reportAvailability(false);
    ready = ['Amount', 'Wallet', 'Same price'].includes(String(error.message));
    if (error.status === 401) {
      available = true;
      if (auth && (await current())?.token === auth.token) await session.remove('p2p');
      auth = null;
      selected = null;
      counter = false;
      input.value = '';
      log = [];
    }
    render();
    if (error.message !== 'Price service unavailable') status(problem(error), true);
  } finally {
    busy = false;
    for (const button of document.querySelectorAll('button')) button.disabled = false;
  }
}
async function connect() {
  await active();
  status('Check MetaMask to connect your wallet.');
  try {
    provider ??= await createProvider();
    selected = await connectAccount(provider, Error('Wallet'));
  } catch {
    provider = null;
    selected = null;
    throw Error('Wallet');
  }
  await refresh();
}
async function read() {
  await active();
  const account = await current();
  if (!auth || account?.token !== auth.token) throw Object.assign(Error(), { status: 401 });
  const { room } = context;
  const { log: next, checkout: supported } = await request('read', { key: roomKey }, auth.token);
  checkout = supported === true;
  await verifyLog(room, next);
  ensureHistory({ room, log }, next);
  return next;
}
async function reviewPrice() {
  const { tabId, room, role } = context;
  const history = { room, log: await read() };
  if (!checkout) return render();
  const result = await quoteFor(history, role);
  if (result.state === 'waiting') return status('Waiting for the seller to sign the escrow order.');
  if (result.state === 'signed') return status('Quote signed. Wait for the finalized deposit.');
  const { record } = result;
  const { digest } = record.order;
  await active();
  await navigator.locks.request('review:' + tabId, async () => {
    const review = 'review:' + tabId;
    const raw = (await session.get(review))[review];
    const previous = raw === undefined ? undefined : reviewSchema.parse(raw);
    if (
      previous &&
      previous.expires > Date.now() &&
      (previous.order.chainId !== 1 || previous.order.digest !== digest || previous.order.hash)
    )
      throw Error('An existing order needs review.');
    const sig = 'quote-signature:' + digest;
    const saved = (await session.get(sig))[sig];
    if (role === 'seller' && typeof saved === 'string' && saved) {
      await quoteFor(history, role, { digest, signature: saved });
      return status('Quote shared. Wait for the finalized deposit.');
    }
    await session.set({
      [review]: {
        order: record.order,
        expires: record.expires,
        checkout: record.checkout,
        history,
      },
    });
    await chrome.tabs.create({
      url: chrome.runtime.getURL('checkout.html#' + tabId + '/' + digest),
    });
  });
}
async function refresh(silent = false) {
  if (!auth) return render();
  const previous = checkout;
  const next = await read();
  const changed = previous !== checkout || next.length !== log.length;
  if (changed) {
    counter = false;
    input.value = '';
  }
  log = next;
  if (!available) reportAvailability(true);
  if (!silent || changed || !ready) {
    ready = true;
    render();
  }
}
async function send(action: Action) {
  if (!auth || !selected || !provider || auth.account !== context.room[context.role] || !ready)
    throw Error();
  const { room, role } = context;
  const entry = prepareProposal(
    { room, log },
    { role, wallet: selected, action, price: input.value, nonce: '0x' + random(), now: epoch() },
  );
  const account = selected;
  const token = auth.token;
  const wallet = createWalletClient({ transport: custom(provider, { retryCount: 0 }) });
  log = await signAndPublish({ room, log }, entry, {
    read,
    async sign(typed) {
      if ((await wallet.getChainId()) !== 1 || (await wallet.getAddresses())[0] !== account) {
        selected = null;
        throw Error('Wallet');
      }
      status('Check the price and Steam offer in MetaMask.');
      return wallet.signTypedData({ ...typed, account });
    },
    async publish(signed) {
      await active();
      const result = await request('publish', { room, entry: signed }, token);
      return result.log;
    },
  });
  if (action === 'agree') await refresh();
  counter = false;
  input.value = '';
  render();
  await notify(context.tabId, { type: 'discussion-updated' }).catch(() => {});
}
async function init() {
  const tab = (await chrome.tabs.getCurrent())?.id;
  if (tab === undefined) throw Error();
  key = 'discuss:' + tab;
  const entry = (await session.get(key))[key];
  context = discussionSchema.parse(entry);
  const { room, role } = context;
  roomKey = await keyFor(room);
  await active();
  byId('heading').textContent = role === 'seller' ? 'You give' : 'You receive';
  byId('offer').textContent = 'Steam offer #' + room.offer;
  byId('buyer').textContent = room.buyer;
  byId('seller').textContent = room.seller;
  byId('items').textContent = room.items.length === 1 ? '1 item' : room.items.length + ' items';
  input.addEventListener('input', () => {
    if (byId('status').hasAttribute('data-error') && selected) status(signerLabel(selected));
    updatePriceLabel(counter);
  });
  byId('deal').hidden = false;
  void showItems(room, context.tabId, () => expired);
  byId('classes').textContent = room.items.map((x) => x.slice(10)).join(' · ');
  byId('refresh').onclick = () => run(() => refresh());
  byId('disconnect').onclick = () =>
    run(async () => {
      if ((await current())?.token === auth?.token) await session.remove('p2p');
      auth = null;
      selected = null;
      log = [];
      ready = false;
      counter = false;
      input.value = '';
      render();
    });
  const saved = await current();
  auth = saved?.account === room[role] ? saved : null;
  available = Boolean(auth);
  await run(auth ? () => refresh() : checkService);
  poll = setInterval(() => {
    if (context.until <= epoch() || (log.at(-1)?.expiresAt ?? Infinity) <= epoch())
      return stop('Price expired. Reopen the Steam offer to start again.');
    if (!document.hidden && auth && !busy && ready) void run(() => refresh(true));
  }, 6000);
}
init().catch(() => stop('Open an active request from Sent Offers or Incoming Offers.'));
