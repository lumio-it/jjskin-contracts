import type { Address } from 'viem';
import { amount, display, actions, other } from '../../exchange/protocol.mjs';
import {
  priceAction,
  canRequestCheckout,
  type Discussion,
  type SignedPrice,
  type Action,
} from '../domain/discussion.ts';
import { steamClass, type Room } from '../domain/offer.ts';
import { notify } from '../infrastructure/messaging.ts';
import { itemPreview, validMarketName, classThumbnail } from './item-view.ts';
import { byId, required } from './dom.ts';

export const input = required(document.querySelector('input'));
export type Command = () => void | Promise<void>;
export const status = (text: string, error = false) => {
  byId('status').toggleAttribute('data-error', error);
  byId('status').textContent = text;
};
const title = { buyer: 'Buyer', seller: 'Seller' };
function addButton(text: string, fn: Command, run: (fn: Command) => Promise<void>) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.textContent = text;
  btn.addEventListener('click', (e) => {
    if (e.isTrusted && btn.isConnected && !btn.disabled) void run(fn);
  });
  byId('buttons').append(btn);
}
export async function showItems(room: Room, tabId: number, isExpired: () => boolean) {
  const counts = new Map<string, number>();
  for (const key of room.items) counts.set(key, (counts.get(key) ?? 0) + 1);
  const rows = [...counts].map(([key, count]) => {
    const classId = steamClass.exec(key)?.[1] ?? '';
    const row = document.createElement('li');
    const quantity = count === 1 ? '' : count + ' × ';
    itemPreview(row, {
      src: classThumbnail(classId),
      fallback: quantity + 'CS2 class #' + classId,
    });
    byId('previews').append(row);
    return { key, row, quantity };
  });
  // Rendering a thumbnail must never block checking the offer or its signatures.
  const names = await notify(tabId, {
    type: 'discussion-items',
    room,
  }).catch(() => null);
  if (!Array.isArray(names) || isExpired()) return;
  const catalog = new Map<string, string>();
  for (const pair of names)
    if (
      Array.isArray(pair) &&
      pair.length === 2 &&
      typeof pair[0] === 'string' &&
      validMarketName(pair[1])
    )
      catalog.set(pair[0], pair[1]);
  for (const { key, row, quantity } of rows) {
    const name = catalog.get(key);
    if (!validMarketName(name)) continue;
    row.querySelector('span')?.remove();
    itemPreview(row, { name: quantity + name });
  }
}
export function signerLabel(selected: Address) {
  return 'Signing as ' + selected.slice(0, 8) + '…' + selected.slice(-6);
}
export function updatePriceLabel(counter: boolean) {
  const submit = byId('buttons').firstElementChild;
  if (!submit || byId('price').hidden) return;
  const verb = counter ? 'Counter at ' : 'Propose ';
  try {
    submit.textContent = verb + display(amount(input.value.trim())) + ' USDC';
  } catch {
    submit.textContent = counter ? 'Sign counteroffer' : 'Sign proposal';
  }
}

type Model = Readonly<{
  context: Discussion;
  log: readonly SignedPrice[];
  auth: boolean;
  ready: boolean;
  available: boolean;
  checkout: boolean;
  counter: boolean;
  selected: Address | null;
}>;
type Controls = Readonly<{
  run: (fn: Command) => Promise<void>;
  signIn: Command;
  checkService: Command;
  reviewPrice: Command;
  connect: Command;
  send: (action: Action) => Promise<void>;
  setCounter: (value: boolean) => void;
}>;
export function renderDiscussion(
  { context, log, auth, ready, available, checkout, counter, selected }: Model,
  { run, signIn, checkService, reviewPrice, connect, send, setCounter }: Controls,
) {
  const button = (label: string, fn: Command) => addButton(label, fn, run);
  const { room, role } = context;
  const latest = log.at(-1);
  const mine = log.find((m) => m.role === role);
  const theirs = log.find((m) => m.role === other(role));
  const allowed = actions(log, role);
  byId('buttons').replaceChildren();
  byId('deal').hidden = false;
  byId('proposal').hidden = false;
  byId('proposal').toggleAttribute('data-counter', counter && ready);
  byId('proposal').toggleAttribute('data-unpaid', latest?.action === 'agree' && ready);
  byId('proposal').toggleAttribute('data-unavailable', !auth && !available);
  byId('safety').hidden = !auth || !ready;
  byId('safety').textContent = !allowed.length
    ? 'Keep the Steam offer pending until the deposit is verified.'
    : 'Signing moves no funds. Keep the offer pending.';
  byId('price').hidden = true;
  byId('refresh').hidden = !auth;
  byId('disconnect').hidden = !auth;
  byId('wallets').replaceChildren();
  const price = byId('amount');
  price.replaceChildren();
  if (latest) {
    const currency = document.createElement('span');
    currency.textContent = 'USDC';
    price.append(display(latest.units) + ' ', currency);
  }
  byId('state').textContent = !latest
    ? 'No price proposed'
    : latest.action === 'agree'
      ? 'Price agreed · Unpaid'
      : latest.action === 'withdraw'
        ? 'Proposal withdrawn'
        : latest.role === role
          ? 'Your proposal · Awaiting reply'
          : title[latest.role] + ' proposal · Signature checked';
  byId('expires').textContent =
    latest && ready && allowed.length
      ? 'Valid until ' + new Date(latest.expiresAt * 1000).toLocaleTimeString()
      : '';
  for (const m of [mine, theirs].filter((m) => m !== undefined)) {
    const p = document.createElement('p');
    p.textContent = title[m.role] + ' · ' + m.wallet;
    byId('wallets').append(p);
  }
  if (!auth) {
    if (!available) {
      byId('state').textContent = 'Price service unavailable';
      status('Keep the Steam offer pending. Try again later.');
      button('Retry connection', checkService);
      return;
    }
    byId('state').textContent = 'Check for a price';
    status(
      'Sign in to view proposals. Signing shares both Steam IDs, the offer number, item classes, price and your wallet with JJSKIN.',
    );
    button('Continue with Steam', signIn);
    return;
  }
  if (!ready) {
    byId('state').textContent = 'Price update unavailable';
    byId('amount').textContent = '';
    status('Could not check the latest price. Refresh before continuing.');
    return;
  }
  if (!allowed.length) {
    byId('safety').hidden = latest?.action !== 'agree';
    if (latest?.action !== 'agree') return status('This discussion is closed.');
    if (!canRequestCheckout(room, latest))
      return status('Check the price and select one item for checkout.');
    if (!checkout)
      return status('Both wallets signed this price. Ethereum checkout is unavailable.');
    status(
      role === 'seller'
        ? 'Review the exact item and payout address before signing.'
        : 'The seller must sign the escrow order before you deposit.',
    );
    button(role === 'seller' ? 'Review sale' : 'Review deposit', reviewPrice);
    return;
  }
  const decision = priceAction(log, role, selected);
  if (!selected || decision === 'connect') {
    status(
      allowed.includes('agree')
        ? 'Connect your wallet to agree or counter.'
        : mine
          ? 'Reconnect the wallet you used to sign.'
          : 'Connect your wallet to propose a price.',
    );
    button('Connect MetaMask', connect);
    return;
  }
  if (decision === 'reconnect') {
    status('Select the wallet that signed your previous price in MetaMask, then reconnect.');
    button('Reconnect MetaMask', connect);
    return;
  }
  if (decision === 'same-wallet') {
    status('Buyer and seller need distinct wallets.');
    button('Reconnect MetaMask', connect);
    return;
  }
  if (!mine) {
    const signer = document.createElement('p');
    signer.textContent = 'Signing as ' + selected;
    byId('wallets').append(signer);
  }
  status(signerLabel(selected));
  if (allowed.includes('offer') || (counter && allowed.includes('counter'))) {
    byId('price').hidden = false;
    byId('label').textContent = counter ? 'Your counteroffer' : 'Your price';
    button(counter ? 'Sign counteroffer' : 'Sign proposal', () =>
      send(counter ? 'counter' : 'offer'),
    );
    updatePriceLabel(counter);
    if (counter)
      button('Back', () => {
        setCounter(false);
      });
  } else if (latest && allowed.includes('agree')) {
    button('Agree to ' + display(latest.units) + ' USDC', () => send('agree'));
    if (allowed.includes('counter'))
      button('Suggest another price', () => {
        setCounter(true);
        input.focus();
      });
  } else if (allowed.includes('withdraw')) {
    button('Withdraw proposal', () => send('withdraw'));
  }
}
