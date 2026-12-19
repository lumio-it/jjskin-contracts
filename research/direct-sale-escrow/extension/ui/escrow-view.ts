import type { EscrowReview } from '../domain/receipt.ts';
import { element, required } from './dom.ts';
import { detail, disclosure, qr, utc, type PresentReview, type Confirm } from './receipt-view.ts';
import { send } from '../infrastructure/messaging.ts';
// Only the checked seller terms or buyer quote can open a wallet review.
export function escrowReview(order: EscrowReview, onConfirm: Confirm): PresentReview | undefined {
  const { id, role, assets, contract, stage, seller, protectionEnd, expires } = order;
  const ethereum = order.chainId === 1;
  const network = ethereum ? 'Ethereum mainnet' : 'Sapphire testnet';
  const symbol = ethereum ? 'USDC' : 'fUSDC';
  const explorer = ethereum
    ? 'https://etherscan.io/address/'
    : 'https://explorer.oasis.io/testnet/sapphire/address/';
  if (
    ethereum &&
    (order.reference !== explorer + contract ||
      (!(role === 'buyer' && ['quote', 'mined'].includes(stage)) &&
        !(
          role === 'seller' &&
          (['sign', 'signed'].includes(stage) || (stage === 'funded' && order.finalizedBlock))
        )))
  )
    return;
  const buyer = role === 'buyer';
  const payable =
    buyer && stage === 'quote' && order.checkout === true && !order.hash && !order.closed;
  const signing =
    ethereum &&
    !buyer &&
    stage === 'sign' &&
    order.checkout === true &&
    !order.hash &&
    !order.closed;
  const states: Record<EscrowReview['stage'], [string, string, string]> = {
    sign: [
      'Review sale',
      'Sale price',
      'Sign the price in MetaMask. Keep the Steam offer pending until the deposit is finalized.',
    ],
    signed: ['Quote signed', 'Sale price', 'No deposit confirmed. Keep the offer pending.'],
    quote: [
      'Signed quote',
      'Quoted price',
      payable
        ? ethereum
          ? 'Review the price, payout wallet and Steam offer before committing real USDC.'
          : 'Test tokens only. Review the deposit in JJSKIN before opening MetaMask.'
        : 'Waiting for the buyer’s deposit. Keep this offer pending.',
    ],
    mined: [
      'Deposit mined',
      'Awaiting finality',
      'Keep the offer pending until the seller verifies the finalized deposit.',
    ],
    funded: [
      ethereum ? 'Deposit finalized' : 'Escrow funded',
      'In escrow',
      buyer
        ? 'The seller can now review the deposit. You can go offline.'
        : 'Check your payout wallet and the item before accepting in Steam.',
    ],
    confirming: [
      'Confirm in Steam',
      'In escrow',
      'Match the Steam accounts, offer and item before confirming this transfer. Protection starts after delivery.',
    ],
    protected: [
      'Trade protected',
      'In escrow',
      'After protection ends, delivery must be verified again before payout.',
    ],
    checking: [
      'Checking delivery',
      'In escrow',
      'Payment stays locked until the contract receives fresh delivery evidence.',
    ],
    released: ['Test payout complete', 'Paid to seller', 'The seller received the test tokens.'],
    refunded: ['Test refund complete', 'Returned to buyer', 'The buyer received the test tokens.'],
  };
  const total = order.amount + ' ' + symbol;
  function render(content: HTMLElement) {
    const [, label, message] = states[stage];
    const receipt = element('section', '', 'receipt');
    const terms = element('div', '', 'sale');
    const amount = element('dl', '', 'overview');
    amount.append(detail(label, total, 'amount'));
    const item = element('p', order.item || 'CS2 item · Asset ' + assets[0], 'item-name');
    const pricing = element('p', 'No JJSKIN fee', 'estimate');
    terms.append(amount, item, pricing);
    if (order.item)
      send({ type: 'reference-prices', names: [order.item] })
        .then((result) => {
          const price = result?.matches?.[0];
          if (!price || !Number.isSafeInteger(price.cents) || price.cents <= 0) return;
          const asOf =
            price.historical && price.timestamp !== null
              ? new Date(price.timestamp).toISOString().slice(0, 10)
              : 'ask';
          pricing.textContent =
            'JJSKIN $' + (price.cents / 100).toFixed(2) + ' · ' + asOf + ' · No fee';
        })
        .catch(() => {});
    const rows = element('dl', '', 'terms');
    const wallet = detail('Payout wallet', seller.slice(0, 6) + '…' + seller.slice(-6));
    required(wallet.querySelector('dd')).title = seller;
    if (
      stage === 'confirming' &&
      !buyer &&
      /^\d{6}$/.test(order.sellerSuffix ?? '') &&
      /^\d{6}$/.test(order.buyerSuffix ?? '')
    ) {
      rows.append(
        detail('Your Steam ID', '…' + order.sellerSuffix),
        detail('Buyer Steam ID', '…' + order.buyerSuffix),
      );
    }
    rows.append(
      ethereum ? detail('Payment', 'Real USDC') : detail('Test tokens', 'No cash value'),
      wallet,
    );
    if (['funded', 'confirming', 'protected', 'checking', 'refunded'].includes(stage))
      rows.append(detail('Paid to seller', '0.00 ' + symbol));
    if (ethereum && stage === 'funded')
      rows.append(detail('Finalized block', order.finalizedBlock ?? 'Unavailable'));
    const quoted = ['quote', 'sign', 'signed'].includes(stage);
    if (quoted && !ethereum) rows.append(detail('Fund by', utc(order.fundBy)));
    if (stage === 'protected') {
      rows.append(detail('Protection ends', utc(protectionEnd)));
      if (order.recheckAt) rows.append(detail('Delivery check', utc(order.recheckAt)));
    }
    terms.append(rows, element('p', message, 'notice'));
    if (payable || signing) {
      const open = element('button', signing ? 'Review sale' : 'Review deposit', 'confirm');
      open.type = 'button';
      open.addEventListener('click', async (event) => {
        if (!event.isTrusted || !open.isConnected || open.disabled || Date.now() >= expires) return;
        open.disabled = true;
        const opened = await onConfirm({ stage: 'checkout', id, orderId: order.digest });
        open.disabled = false;
        if (opened !== true) open.textContent = 'Refresh the quote';
      });
      terms.append(open);
    }
    const code = element('div', '', 'code');
    const link = element('a', 'View contract ↗');
    link.href = explorer + contract;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    const copy = element('button', 'Copy contract', 'copy');
    copy.type = 'button';
    copy.setAttribute('aria-live', 'polite');
    copy.addEventListener('click', async (event) => {
      if (!event.isTrusted || !copy.isConnected || copy.disabled || Date.now() >= expires) return;
      copy.disabled = true;
      try {
        await navigator.clipboard.writeText(contract);
        copy.textContent = 'Address copied';
      } catch {
        copy.textContent = 'Select address below';
      }
      setTimeout(() => {
        copy.disabled = false;
        copy.textContent = 'Copy contract';
      }, 2200);
    });
    const heading = element('div');
    heading.append(link, copy);
    code.append(
      qr(
        order.matrix,
        ethereum
          ? 'View contract on Etherscan. Read only.'
          : 'View contract on Oasis Explorer. Read only.',
        148,
      ),
      heading,
      element('code', contract),
      element('p', 'For verification only. Never send tokens directly.'),
    );
    const details = disclosure('Order details');
    const ids = element('dl', '', 'ids');
    ids.append(
      detail('Network', network + ' · ' + order.chainId),
      detail('Order ID', order.digest),
      detail('Buyer wallet', order.buyer),
      detail('Payout wallet', seller),
      detail(ethereum ? 'Circle USDC' : 'Test token', order.token),
      detail('Steam asset', assets.join(', ')),
    );
    if (quoted && ethereum) ids.append(detail('Quote valid until', utc(order.fundBy)));
    if (order.hash) ids.append(detail('Funding transaction', order.hash));
    details.append(ids);
    receipt.append(terms, code);
    content.append(receipt, details);
  }
  return (view) => {
    if (
      Date.now() >= expires ||
      !Object.hasOwn(states, stage) ||
      view.draft ||
      !['buyer', 'seller'].includes(role) ||
      view.sent !== buyer ||
      view.id !== id ||
      view.inactive !== order.closed ||
      assets.length !== 1 ||
      view.items?.give !== (buyer ? 0 : 1) ||
      view.items?.receive !== (buyer ? 1 : 0) ||
      (view.assets && (view.assets.length !== 1 || view.assets[0] !== assets[0]))
    )
      return;
    return {
      title: states[stage][0],
      summaryAmount: total,
      reason: network + ' · #' + id,
      stage,
      render,
    };
  };
}
