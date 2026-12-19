import { refundPage } from './refund.ts';
import { z } from 'zod';
import {
  action,
  createCheckoutView,
  status,
  stop,
  unavailable,
  payment,
  paymentUnavailable,
  publicReceiptView,
  showReceiptAddress,
} from './checkout-view.ts';
import { isCurrentReview, maySubmit, type CheckoutStage } from '../domain/checkout.ts';
import { reviewRecord } from '../infrastructure/discussion-api.ts';
import { isObject } from '../infrastructure/objects.ts';
import { saveRecovery, savedRecovery } from '../infrastructure/recovery.ts';
import { notify } from '../infrastructure/messaging.ts';
import { connectAccount, createProvider } from '../infrastructure/provider.ts';
import type { StreamProvider } from '@metamask/providers';
import { readPaymentReceipt, sellerPayment } from '../../tdx/replay/seller-payment.mjs';
import { quoteFor } from '../infrastructure/negotiated.ts';
import { matchAgreement } from '../../exchange/agreement.mjs';
import { ethereumDeployment, matchesDeployment, pinnedReceipt } from '../domain/ethereum.ts';
import {
  CheckoutError,
  verifyCheckout,
  walletCheckout,
  verifySellerRequest,
  sellerQuote,
} from '../../tdx/replay/wallet-checkout.mjs';

const submission = z
  .strictObject({ stage: z.enum(['approve', 'fund']), hash: z.string().regex(/^0x[0-9a-f]{64}$/i) })
  .optional();
const session = chrome.storage.session;
const get = async (key: string): Promise<unknown> => (await session.get(key))[key];

async function offerBackup(digest: string) {
  const encoded = await savedRecovery(digest);
  if (!encoded || document.querySelector('#recovery')) return;
  const link = document.createElement('a');
  link.id = 'recovery';
  link.textContent = 'Download private recovery file';
  link.download = 'jjskin-' + digest + '.json';
  link.href = URL.createObjectURL(new Blob([encoded], { type: 'application/json' }));
  document.querySelector('main')?.append(link);
}

// A bookmark contains only the public digest. This path cannot request accounts,
// switch networks, sign a quote or send a transaction.
function openReceipt(digest: string) {
  if (!ethereumDeployment || !pinnedReceipt(digest)) return unavailable();
  void offerBackup(digest).catch(() => {});
  const render = publicReceiptView(digest, ethereumDeployment.escrow);
  let provider: StreamProvider | undefined;
  action.addEventListener('click', async (event) => {
    if (!event.isTrusted || action.disabled || action.hidden) return;
    action.disabled = true;
    status.textContent = 'Checking the finalized escrow and Circle USDC transfer…';
    try {
      provider ??= await createProvider();
      const submitted = submission.parse(await get('checkout:' + digest));
      const hash = submitted?.stage === 'fund' ? submitted.hash : undefined;
      const result = await readPaymentReceipt(provider, digest, undefined, hash);
      render(result);
      document.querySelector('#refund')?.remove();
      if (result.stage === 'funded' && (await savedRecovery(digest))) {
        const link = document.createElement('a');
        link.id = 'refund';
        link.href = '#refund/' + digest;
        link.textContent = 'Review a cancelled offer';
        document.querySelector('main')?.append(link);
      }
    } catch {
      provider = undefined;
      paymentUnavailable();
    } finally {
      action.disabled = action.hidden;
    }
  });
}

function followPayment(read: () => ReturnType<typeof sellerPayment>) {
  const update = async () => {
    try {
      const result = await read();
      payment(result);
      if (result.stage === 'released' || result.stage === 'refunded') return;
    } catch {
      paymentUnavailable();
    }
    setTimeout(update, 15000);
  };
  setTimeout(update, 15000);
}

async function main() {
  const refund = /^#refund\/(0x[0-9a-f]{64})$/.exec(location.hash);
  if (refund?.[1]) return refundPage(refund[1]);
  const saved = /^#receipt\/(0x[0-9a-f]{64})$/.exec(location.hash);
  if (saved?.[1]) return openReceipt(saved[1]);
  const match = /^#([0-9]+)\/(0x[0-9a-f]{64})$/.exec(location.hash);
  if (!match?.[1] || !match[2]) throw Error();
  const [, tab, digest] = match;
  const key = 'review:' + tab;
  const lock = 'checkout:' + digest;
  const record = reviewRecord.parse(await get(key));
  if (record.order.digest !== digest) throw Error();
  const ethereum = record.order.chainId === 1;
  if (ethereum && !matchesDeployment(record.order)) return unavailable();
  if (record.history) await matchAgreement(record.history, record, record.order.role);
  const signing = ethereum && record.order.role === 'seller';
  if (signing) await verifySellerRequest(record);
  else await verifyCheckout(record);
  const { order, expires } = record;
  const view = createCheckoutView(order, expires);
  if (ethereum && ethereumDeployment?.kind === 'tdx')
    document
      .querySelector('#terms')
      ?.append(' This browser saves Steam IDs and offer details for recovery.');
  const { display, receipt, network } = view;
  let stage: CheckoutStage = 'connect';
  let wallet: ReturnType<typeof sellerQuote> | ReturnType<typeof walletCheckout> | undefined;
  let provider: StreamProvider | undefined;
  const expired = () => {
    const quoteEnded = order.fundBy !== undefined && Date.now() >= order.fundBy * 1000;
    if (ethereum && !signing && !quoteEnded)
      return stop(
        'Recheck the Steam offer before paying. Check MetaMask for pending transactions first.',
      );
    stop('Review expired. Refresh in Steam and check any pending wallet transactions.');
  };
  const timer = setTimeout(expired, expires - Date.now());
  display(stage);
  const signatureKey = 'quote-signature:' + digest;
  if (signing && (await get(signatureKey)))
    return stop('Quote already signed. Keep the Steam offer pending.');
  const pending = submission.parse(await get(lock));
  if (pending?.hash) receipt(pending.hash);
  action.addEventListener('click', async (event) => {
    if (!event.isTrusted || action.disabled || action.hidden) return;
    action.disabled = true;
    const selected = stage;
    try {
      await navigator.locks.request(lock, { ifAvailable: true }, async (held) => {
        if (!held) throw new CheckoutError('Another tab is reviewing this order.');
        const fresh = reviewRecord.safeParse(await get(key)).data;
        if (!fresh || !isCurrentReview(record, fresh, Date.now()))
          throw new CheckoutError('Refresh the offer in Steam.');
        if (record.history) {
          await matchAgreement(record.history, fresh, order.role);
          const check = await quoteFor(record.history, order.role);
          if (check.state !== 'review' || check.record.order.digest !== digest)
            throw new CheckoutError('Order changed. Reopen this price in Steam.');
        }
        const sent = submission.parse(await get(lock));
        if (sent?.hash) receipt(sent.hash);
        if (selected === 'switch') {
          if (!provider || !wallet) throw Error();
          await provider.request({
            method: 'wallet_switchEthereumChain',
            params: [{ chainId: ethereum ? '0x1' : '0x5aff' }],
          });
          stage = await wallet.inspect();
        } else if (selected === 'connect') {
          provider = await createProvider();
          status.textContent = 'Check MetaMask to connect your wallet.';
          await connectAccount(
            provider,
            new CheckoutError('Open MetaMask in Chrome, then refresh this page.'),
          );
          wallet = signing ? sellerQuote(provider, record) : walletCheckout(provider, record);
          status.textContent = signing
            ? 'Checking your payout address and the escrow…'
            : 'Checking the escrow and buyer balance…';
          stage =
            Number(await provider.request({ method: 'eth_chainId' })) === order.chainId
              ? await wallet.inspect()
              : 'switch';
        } else if (signing) {
          if (
            !provider ||
            !wallet ||
            !('sign' in wallet) ||
            selected !== 'sign' ||
            (await get(signatureKey))
          )
            return stop('Refresh the offer in Steam.');
          status.textContent = 'Check the price and payout wallet in MetaMask.';
          await saveRecovery(record);
          const signature = await wallet.sign();
          clearTimeout(timer);
          const live = reviewRecord.safeParse(await get(key)).data;
          if (!isCurrentReview(record, live, Date.now())) return expired();
          await session.set({
            [signatureKey]: signature,
            [key]: { order: { ...order, stage: 'signed' }, expires },
          });
          await notify(Number(tab), { type: 'receipt-updated', digest }).catch(() => {});
          if (record.history) {
            try {
              const shared = await quoteFor(record.history, order.role, { digest, signature });
              if (shared.state !== 'signed') throw Error();
            } catch {
              return stop(
                'Quote signed but not shared. Reopen the price and select Review sale to retry.',
              );
            }
          }
          const source = provider;
          showReceiptAddress(digest);
          void offerBackup(digest).catch(() => {});
          view.quoteSigned();
          return followPayment(() => sellerPayment(source, record, signature));
        } else {
          if (!wallet || !('submit' in wallet) || (selected !== 'approve' && selected !== 'fund'))
            throw Error();
          if (!maySubmit(selected, sent))
            throw new CheckoutError(
              'Check the previous transaction in MetaMask before continuing.',
            );
          status.textContent = 'Review in MetaMask. Check the network, recipient and exact amount.';
          await saveRecovery(record);
          stage = await wallet.submit(selected, async (hash) => {
            if (ethereum && selected === 'fund') {
              // The wallet has submitted a transaction. Only its receipt can confirm funding.
              clearTimeout(timer);
              showReceiptAddress(digest);
              void offerBackup(digest).catch(() => {});
            }
            await session.set({ [lock]: { hash, stage: selected } });
            receipt(hash);
            status.textContent = 'Waiting for the transaction receipt…';
          });
        }
        if (stage === 'funded') {
          clearTimeout(timer);
          const funding = submission.parse(await get(lock));
          if (funding?.stage === 'fund') {
            // The exact receipt, calldata and locked amount have all matched.
            // Never send the signed quote or any wallet instruction to Steam.
            const live = reviewRecord.safeParse(await get(key)).data;
            if (isCurrentReview(record, live, Date.now())) {
              const funded = { ...order, stage: ethereum ? 'mined' : 'funded', hash: funding.hash };
              await session.set({ [key]: { order: funded, expires } });
              await notify(Number(tab), { type: 'receipt-updated', digest }).catch(() => {});
            }
          }
          if (ethereum && provider) {
            const source = provider;
            showReceiptAddress(digest);
            display(stage);
            const hash = funding?.stage === 'fund' ? funding.hash : undefined;
            return followPayment(() => readPaymentReceipt(source, digest, undefined, hash));
          }
        }
        if (Date.now() >= expires) return expired();
        if (stage === sent?.stage || (sent?.stage === 'fund' && stage !== 'funded'))
          return stop('A payment request was already submitted. Check its receipt in MetaMask.');
        display(stage);
      });
    } catch (error) {
      if (Date.now() >= expires) return expired();
      if (isObject(error) && error.code === 4001) {
        status.textContent = 'Request declined in MetaMask. No retry will be sent automatically.';
        action.disabled = false;
      } else if (isObject(error) && error.code === 4902)
        stop('Select ' + network + ' (' + order.chainId + ') in MetaMask, then reopen the quote.');
      else
        stop(
          error instanceof CheckoutError
            ? error.message
            : 'Could not confirm the transaction. Check MetaMask activity and refresh the offer before retrying.',
        );
    }
  });
}
// Navigating between bookmarks in the same tab must clear the old receipt.
window.addEventListener('hashchange', () => location.reload());
main().catch(() => stop('Open a fresh quote from Steam to review this order.'));
