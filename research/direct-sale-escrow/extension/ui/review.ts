import type { LocalOrder, Review, Draft } from '../domain/receipt.ts';
import { element } from './dom.ts';
import { escrowReview } from './escrow-view.ts';
import { detail, disclosure, qr, utc, type PresentReview, type Confirm } from './receipt-view.ts';

// A local draft deliberately has no offer ID, account addresses or authorization.
export function localReview(order: Review, onConfirm: Confirm): PresentReview | undefined {
  if (order.chainId !== 31337) return escrowReview(order, onConfirm);
  return localView(order, onConfirm);
}
function localView(order: LocalOrder | Draft, onConfirm: Confirm): PresentReview {
  const kind = order.stage === 'draft' ? undefined : order.kind;
  const offerState = order.stage === 'draft' ? undefined : order.offerState;
  function reference() {
    const section = disclosure('Order QR');
    section.append(
      element('p', 'Scan to compare order details only. Never send tokens to the escrow address.'),
      qr(
        order.stage === 'draft' ? [] : order.matrix,
        'Order reference only. No payment request.',
        244,
      ),
    );
    return section;
  }

  const { role, stage, amount, assets } = order;
  const buyer = role === 'buyer';
  const total = amount + ' fUSDC';
  const failures: Record<number, string> = {
    5: 'The offer expired.',
    6: 'The buyer cancelled the offer.',
    7: 'The seller declined the offer.',
    10: 'Mobile confirmation was cancelled.',
  };
  const failure = offerState && failures[offerState];
  const refundReason = failure || 'The trade was reversed.';
  const states: Record<LocalOrder['stage'] | 'draft', [string, string]> = {
    draft: [
      'Review Steam offer',
      'Send the request in Steam. The seller can then sign a price for this exact offer.',
    ],
    sign: [
      'Sign the quote',
      'Signing sets your price. Keep the Steam offer pending until the full deposit appears.',
    ],
    approve: [
      'Review your order',
      'Approval sets a spending limit. Your balance stays the same until you fund the escrow.',
    ],
    fund: [
      'Confirm payment',
      'The contract holds your payment until delivery is final. A verified reversal returns it to you.',
    ],
    funded: [
      'Escrow funded',
      buyer
        ? 'Payment is locked. The seller can now review the deposit.'
        : 'The deposit matches this offer. Check your payout wallet before accepting in Steam.',
    ],
    protected: [
      'Trade protected',
      'Funds stay locked until delivery is verified after Steam protection ends.',
    ],
    unconfirmed: [
      'Waiting for evidence',
      'Funds stay locked. Retry verification or sign a joint resolution with the other trader.',
    ],
    settling: [
      'Settlement pending',
      kind === 'delivered'
        ? 'Delivery verified. Waiting for the contract to pay the seller.'
        : refundReason + ' Waiting for the contract to refund the buyer.',
    ],
    released: ['Payment released', 'The escrow paid the seller in full.'],
    refunded: [
      'Buyer refunded',
      refundReason + ' The escrow returned the full amount to the buyer.',
    ],
  };
  const [title, message] = states[stage];
  const amountLabel =
    stage === 'draft'
      ? 'Proposed price'
      : stage === 'sign'
        ? 'Sale price'
        : stage === 'refunded'
          ? 'Refund to buyer'
          : stage === 'released'
            ? 'Seller received'
            : stage === 'approve' || stage === 'fund'
              ? 'You pay'
              : 'In escrow';
  function itemLabel() {
    if (kind === 'failed') return 'Never transferred';
    if (kind === 'reversed') return 'Returned to seller';
    if (stage === 'unconfirmed') return 'Order items';
    if (kind === 'delivered' || stage === 'protected') return buyer ? 'You received' : 'You gave';
    return buyer ? 'You receive' : 'You give';
  }
  function render(content: HTMLElement) {
    const draft = order.stage === 'draft';
    const overview = element('dl', '', 'overview');
    overview.append(
      detail(amountLabel, total, 'amount'),
      detail(itemLabel(), assets.length === 1 ? '1 CS2 item' : assets.length + ' CS2 items'),
    );
    const rows = element('dl', '', 'terms');

    rows.append(
      detail(buyer ? 'Seller Steam ID' : 'Buyer Steam ID', order.partner),
      detail('Extension and contract fees', '0.00 fUSDC'),
    );
    if (stage === 'approve' || stage === 'fund')
      rows.append(detail('Network gas', 'Paid separately in test ETH'));
    if (stage === 'protected') rows.append(detail('Protection ends', utc(order.protectionEnd)));
    if (draft) {
      content.append(overview, rows, element('p', message, 'notice'));
      return;
    }
    if (['sign', 'approve', 'fund'].includes(stage))
      rows.append(detail('Fund by', utc(order.fundBy)));
    if (['sign', 'approve', 'fund', 'funded'].includes(stage)) {
      rows.append(
        detail('Asset IDs', assets.join(', ')),
        detail('Seller receives at', order.seller, 'recipient'),
      );
    }
    const contract = disclosure('Order and contract');
    contract.append(
      element('p', 'For verification only. A direct token transfer will not fund this order.'),
    );
    const ids = element('dl', '', 'ids');
    ids.append(
      detail('Network', 'Anvil · 31337'),
      detail('Order ID', order.digest),
      detail('Escrow contract', order.contract, 'contract'),
      detail('Test token', order.token),
      detail('Buyer wallet', order.buyer),
      detail('Seller wallet', order.seller),
      detail('Original asset IDs', assets.join(', ')),
    );
    contract.append(ids);
    content.append(overview, rows);
    content.append(element('p', message, 'notice'));
    if (stage === 'sign' || stage === 'approve' || stage === 'fund') {
      const action = element(
        'button',
        stage === 'sign'
          ? 'Sign quote · #' + order.id
          : (stage === 'approve' ? 'Approve ' : 'Fund escrow · ') + total,
        'confirm',
      );
      action.type = 'button';
      action.addEventListener('click', async (event) => {
        if (!event.isTrusted || action.disabled || !action.isConnected) return;
        action.disabled = true;
        action.textContent = 'Waiting for local confirmation…';
        const confirmed = await onConfirm({
          stage,
          id: order.id,
          orderId: order.digest,
          units: order.units,
          contract: order.contract,
          chainId: 31337,
          token: order.token,
        });
        if (action.isConnected && confirmed !== true)
          action.textContent = 'Review expired. Refresh the offer.';
      });
      content.append(action);
    }
    const extra = element('div', '', 'extra');
    extra.append(contract);
    if (stage !== 'sign') extra.append(reference());
    content.append(extra);
  }
  return ({ draft = false, partner, id, sent, inactive, items, assets: selected }) => {
    if (draft !== (stage === 'draft') || (draft && !buyer)) return;
    function mismatch(title: string, message: string) {
      return {
        title,
        reason: 'Local test · Offer does not match the proposal',
        warning: true,
        render: (content: HTMLElement) => content.append(element('p', message)),
      };
    }
    if (draft && partner !== order.partner)
      return mismatch(
        'Check the trade partner',
        'Open the Steam trade link for the seller in the proposal.',
      );
    // Steam slots can appear in any order. A duplicate, unknown or substituted
    // asset cannot stand in for another item with the same count.
    const ids = new Set(selected);
    if (
      items?.give !== (buyer ? 0 : assets.length) ||
      items?.receive !== (buyer ? assets.length : 0) ||
      ((selected || draft) && (ids.size !== assets.length || !assets.every((id) => ids.has(id))))
    ) {
      if (draft)
        return mismatch(
          'Check the selected items',
          'Select exactly the CS2 items listed in the proposal. Leave your side empty.',
        );
      return;
    }
    if (draft) {
      return {
        title: 'Review Steam offer',
        reason:
          'Direct trade · Anvil test · ' +
          assets.length +
          (assets.length === 1 ? ' item' : ' items'),
        stage: 'draft',
        render,
      };
    }
    if (order.stage === 'draft' || id !== order.id || buyer !== sent || inactive !== order.closed)
      return;
    return { title, reason: 'Direct trade · #' + id + ' · Anvil test', stage, render };
  };
}
