import { getAddress, type Hex } from 'viem';
import { element, message, progress, showOrder } from './view.ts';
import { connectAccount, createProvider } from '../../../extension/infrastructure/provider.ts';
import { CheckoutError } from '../../../extension/infrastructure/checkout-fees.ts';
import { type Config, intended } from './order.ts';
import { orderHandoff, SyncError } from './handoff.ts';
import { r7Wallet, WalletDeclined, type Step } from './wallet.ts';

declare const R7_ORDER: Config;
const config = R7_ORDER;
const { orderId, terms, mode } = config;
const { order, version } = intended(config);
const button = element('action') as HTMLButtonElement;
const refresh = element('refresh') as HTMLButtonElement;
const explorer = element('tx') as HTMLAnchorElement;
const key = 'r7:' + orderId + ':' + version;
const handoff = orderHandoff(config);
const get = async (field: string): Promise<unknown> => {
  const name = key + ':' + field;
  return (await chrome.storage.local.get(name))[name];
};
const put = (field: string, data: unknown) =>
  chrome.storage.local.set({ [key + ':' + field]: data });
function link(hash: Hex) {
  if (mode !== 'mainnet') return;
  explorer.href = 'https://etherscan.io/tx/' + hash;
  explorer.hidden = false;
}
let wallet: ReturnType<typeof r7Wallet>;
let seller = false;
let refreshTimer: ReturnType<typeof setTimeout> | undefined;
function offer(label: string, next: () => Promise<void>) {
  button.textContent = label;
  button.hidden = false;
  run = next;
}
function waitForUpdate(ms: number, check = review) {
  refreshTimer = setTimeout(() => void perform(check, true), ms);
}
async function verifiedQuote() {
  const saved = await get('quote');
  const signed = await handoff.syncQuote(saved);
  if (signed && !saved) await put('quote', signed);
  return signed;
}
async function send(step: Step, position: '1/2' | '2/2' | '1/1', signed?: unknown) {
  const count = 'MetaMask ' + position;
  button.hidden = true;
  const marker = 'sent:' + step;
  if (await get(marker)) throw Error('Already submitted');
  const saved = await get('opening');
  const refund = step === 'settle';
  message(refund ? 'Checking cancellation…' : 'Checking Steam offer…');
  const packet = await (refund ? handoff.cancelled(saved) : handoff.pending());
  message('Verifying transaction…');
  try {
    await wallet.submit(
      step,
      signed,
      packet,
      saved,
      async (opening) => {
        if (opening) await put('opening', opening);
        await put(marker, 'requested');
        message(
          step === 'approve' ? 'Approve 1.00 USDC' : refund ? 'Confirm refund' : 'Confirm deposit',
          count,
        );
      },
      async (hash) => {
        await put(marker, hash);
        link(hash);
        message(
          step === 'approve'
            ? 'Confirming approval…'
            : refund
              ? 'Confirming refund…'
              : 'Confirming deposit…',
        );
      },
    );
  } catch (error) {
    if (error instanceof WalletDeclined) await chrome.storage.local.remove(key + ':' + marker);
    throw error;
  }
}
async function pay() {
  const signed = await verifiedQuote();
  if (!signed || (await get('sent:fund')) || (await get('sent:approve')) === 'requested')
    throw Error('Check quote or transaction');
  const step = await wallet.next();
  if (step === 'approve') {
    await send('approve', '1/2', signed);
  }
  // A slow approval can outlive a Steam observation. Always read again for funding.
  await send('fund', step === 'approve' ? '2/2' : '1/1', signed);
  await review();
}
async function sellerReview() {
  if (await verifiedQuote()) {
    progress('pay');
    waitForUpdate(30000);
    return message('Waiting for buyer payment');
  }
  progress('quote');
  message('Confirm price and verifier', 'Seller signature');
  offer('Sign quote', async () => {
    if (!(await verifiedQuote())) {
      button.hidden = true;
      message('Sign quote', 'MetaMask 1/1');
      await put('quote', await wallet.sign());
    }
    await review();
  });
}
async function waitingForReceipt(step: Step) {
  const sent = await get('sent:' + step);
  if (!sent) return false;
  progress(step === 'settle' ? 'refund' : 'pay');
  if (typeof sent === 'string' && /^0x[a-f0-9]{64}$/i.test(sent)) link(sent as Hex);
  message('Request already sent', 'Check MetaMask');
  return true;
}
// Waiting for a seller only needs a local read. Recheck the chain when
// the quote arrives, before enabling Pay.
async function checkForQuote() {
  if (Date.now() / 1000 >= terms.intent.deadline && mode === 'mainnet')
    return message('Steam offer expired');
  if (await verifiedQuote()) return review();
  waitForUpdate(4000, checkForQuote);
}
async function review() {
  button.hidden = true;
  refresh.hidden = false;
  message('Checking escrow…');
  const state = await wallet.state();
  const closed = state.phase === 'released' || state.phase === 'refunded';
  element('caution').hidden = closed;
  if ('hash' in state && state.hash) link(state.hash);
  if (state.phase === 'confirming') {
    progress(state.deposit ? 'pay' : 'refund');
    waitForUpdate(15000);
    return message(
      state.deposit ? 'Confirming deposit…' : 'Confirming settlement…',
      'Wait for Ethereum finality',
    );
  }
  if (closed) {
    progress(state.phase);
    return state.phase === 'refunded'
      ? message('Refund complete', 'Returned to buyer')
      : message('Payment complete', 'Paid to seller');
  }
  if (state.phase === 'funded') {
    progress('refund');
    if (seller) {
      waitForUpdate(30000);
      return message('Funds locked', 'Buyer will cancel');
    }
    if (await waitingForReceipt('settle')) return;
    message('Funds locked', 'Cancel in Steam first');
    return offer('Refund 1.00 USDC', async () => {
      await send('settle', '1/1');
      await review();
    });
  }
  if (seller) return sellerReview();
  if (await waitingForReceipt('fund')) return;
  if ((await get('sent:approve')) === 'requested') {
    progress('pay');
    return message('Wallet result unknown', 'Check MetaMask · Do not retry');
  }
  if (!(await verifiedQuote())) {
    progress('quote');
    waitForUpdate(4000, checkForQuote);
    return message('Waiting for seller signature');
  }
  const step = await wallet.next();
  progress('pay');
  if (step === 'approve' && (await waitingForReceipt('approve'))) return;
  message(
    'Quote verified',
    step === 'approve' ? 'MetaMask · Approve + deposit' : 'MetaMask · Deposit only',
  );
  offer('Pay 1.00 USDC', pay);
}
async function connect(existing = false) {
  await chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  const provider = await createProvider();
  const accounts = existing ? await provider.request({ method: 'eth_accounts' }) : undefined;
  if (existing && (!Array.isArray(accounts) || typeof accounts[0] !== 'string'))
    throw Error('Wallet disconnected');
  const account =
    existing && Array.isArray(accounts)
      ? getAddress(accounts[0])
      : await connectAccount(provider, Error('Wallet disconnected'));
  seller = account === getAddress(order.seller);
  if (!seller && account !== getAddress(order.buyer)) throw Error('Wrong account');
  wallet = r7Wallet(provider, config, account);
  element('role').textContent = seller ? 'Seller' : 'Buyer';
  if (!existing) await put('connected', true);
  await review();
}
let run: () => Promise<void> = connect;
async function perform(task: () => Promise<void>, passive = false) {
  if (refresh.disabled) return;
  clearTimeout(refreshTimer);
  refresh.disabled = button.disabled = true;
  try {
    await navigator.locks.request(key, { ifAvailable: true }, async (lock) => {
      if (!lock) throw Error('Concurrent action');
      await task();
    });
  } catch (error) {
    if (wallet) button.hidden = true;
    const requested = await Promise.all(['approve', 'fund', 'settle'].map((s) => get('sent:' + s)));
    if (requested.includes('requested')) {
      message('Wallet result unknown', 'Check MetaMask · Do not retry');
    } else if (!wallet) message('Select the trade wallet', 'Ethereum mainnet');
    else if (error instanceof WalletDeclined) {
      message('Wallet request declined', 'Refresh to retry');
    } else if (error instanceof CheckoutError) {
      message('Gas check failed', 'Wait and refresh');
    } else if (error instanceof SyncError) {
      if (seller) message('Quote sync failed', 'Refresh to retry');
      else if (requested[1]) message('Cancellation unverified', 'Check Steam, then refresh');
      else if (requested[0]) message('Approval submitted', 'Steam unavailable · Refresh to retry');
      else message('Verification unavailable', 'Refresh to retry');
      if (passive) waitForUpdate(10000);
    } else message('Verification failed', 'Check the order and wallet');
  } finally {
    refresh.disabled = button.disabled = false;
  }
}
for (const control of [refresh, button])
  control.addEventListener('click', (event) => {
    if (!event.isTrusted || control.disabled || control.hidden) return;
    void perform(control === refresh ? review : run);
  });
showOrder(config);
progress('quote');
message('Review trade');
// Reopen a known checkout without requesting account access again. Only
// the explicit Connect button may use eth_requestAccounts.
void get('connected')
  .then(async (known) => {
    if (known === true) await perform(() => connect(true));
    else button.disabled = false;
  })
  .catch(() => {
    button.disabled = false;
  });
