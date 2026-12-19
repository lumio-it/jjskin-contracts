import { required } from './dom.ts';
import type { CheckoutStage } from '../domain/checkout.ts';
import type { EscrowOrder } from '../domain/receipt.ts';
import type { PublicReceipt, sellerPayment } from '../../tdx/replay/seller-payment.mjs';
import { circleUSDC } from '../domain/ethereum.ts';

function select<K extends keyof HTMLElementTagNameMap>(selector: K): HTMLElementTagNameMap[K];
function select(selector: string): HTMLElement;
function select(selector: string) {
  return required(document.querySelector<HTMLElement>(selector));
}
const status = select('#status');
const action = select('button');
const link = select('a');
export function stop(message: string) {
  status.textContent = message;
  action.hidden = true;
  action.disabled = true;
}

export function unavailable() {
  select('#network').textContent = 'Ethereum mainnet';
  select('h1').textContent = 'USDC deposits unavailable';
  return stop('No verified Ethereum escrow is configured. Keep your Steam offer pending.');
}
export function showReceiptAddress(digest: string) {
  select('#expiry').textContent = '';
  history.replaceState(null, '', '#receipt/' + digest);
  select('#bookmark').hidden = false;
}

function showTransaction(hash: string, ethereum: boolean) {
  link.href =
    (ethereum ? 'https://etherscan.io/tx/' : 'https://explorer.oasis.io/testnet/sapphire/tx/') +
    hash;
  link.textContent = 'View transaction ↗ ' + hash.slice(0, 10) + '…' + hash.slice(-8);
  link.title = hash;
  link.hidden = false;
}

export function payment(result: Awaited<ReturnType<typeof sellerPayment>>) {
  if (result.stage === 'waiting') {
    select('#terms').textContent = 'No finalized deposit yet';
    link.hidden = true;
    select('#expiry').textContent = '';
    status.textContent = 'Waiting for Ethereum finality. Keep the offer pending.';
    return;
  }
  showTransaction(result.hash, true);
  select('#expiry').textContent = 'Finalized in block ' + result.block;
  if (result.stage === 'funded') {
    select('#terms').textContent = 'In escrow · Paid to seller 0.00 USDC';
    status.textContent = 'Deposit finalized. Check the current offer and delivery status in Steam.';
    return;
  }
  const paid = result.stage === 'released';
  select('#terms').textContent = paid ? 'Paid to seller' : 'Refunded to buyer';
  select('#amount').setAttribute('data-settled', result.stage);
  status.textContent = paid
    ? `Payment received. The escrow transferred ${result.amount} USDC to the seller.`
    : `Refund complete. The escrow returned ${result.amount} USDC to the buyer.`;
}

export function paymentUnavailable() {
  link.hidden = true;
  select('#expiry').textContent = '';
  select('#terms').textContent = 'Payment status unavailable';
  status.textContent = 'Check the escrow on Ethereum mainnet before accepting any offer.';
}

export function publicReceiptView(digest: string, escrow: string) {
  document.title = 'USDC receipt · JJSKIN';
  select('#network').textContent = 'Ethereum mainnet · 1';
  select('h1').textContent = 'USDC receipt';
  select('#item').textContent = 'Order ' + digest;
  select('#contract').textContent = escrow;
  select('#asset-label').textContent = 'Circle USDC';
  select('#token').textContent = circleUSDC;
  select('#terms').textContent = 'Read only · Steam delivery is not verified here';
  for (const id of ['buyer', 'seller']) select('#' + id).textContent = '—';
  select('section').hidden = false;
  status.textContent =
    'Check the public order on Ethereum through MetaMask. No signature required.';
  action.hidden = false;
  action.disabled = false;
  action.textContent = 'Check payment';
  return (result: PublicReceipt) => {
    if (result.stage !== 'waiting') {
      select('#amount').textContent = result.amount + ' USDC';
      select('#buyer').textContent = result.buyer;
      select('#seller').textContent = result.seller;
    }
    payment(result);
    if (result.stage === 'released' || result.stage === 'refunded') action.hidden = true;
  };
}

export function createCheckoutView(order: EscrowOrder, expires: number) {
  const ethereum = order.chainId === 1;
  const signing = ethereum && order.role === 'seller';
  const network = ethereum ? 'Ethereum mainnet' : 'Sapphire testnet';
  const unit = ethereum ? 'USDC' : 'fUSDC';
  const amount = order.amount + ' ' + unit;
  const labels = {
    connect: 'Connect MetaMask',
    sign: 'Sign quote for ' + amount,
    switch: 'Switch to ' + network,
    approve: 'Approve ' + amount,
    fund: 'Deposit ' + amount,
  };
  const instructions = {
    connect: signing
      ? 'Connect the seller payout wallet. No payment will be sent.'
      : 'Connect the buyer wallet. No payment will be sent.',
    sign: 'Sign only this offer and price. Keep the Steam offer pending until the deposit is finalized.',
    switch:
      'This quote only works on ' +
      network +
      ' (' +
      order.chainId +
      '). Switching networks will not send funds.',
    approve:
      'Allow this escrow to spend exactly ' + amount + '. You will review the deposit separately.',
    fund: 'Approval confirmed. Deposit into escrow for this offer only. The seller cannot withdraw yet.',
    funded: ethereum
      ? 'Deposit mined. Keep the Steam offer pending until the seller verifies finality.'
      : 'Deposit confirmed. The seller can now check the escrow before accepting on Steam.',
  };
  function display(stage: CheckoutStage) {
    status.textContent = instructions[stage];
    action.hidden = stage === 'funded';
    action.disabled = action.hidden;
    action.textContent = stage === 'funded' ? '' : labels[stage];
  }
  const receipt = (hash: string) => showTransaction(hash, ethereum);
  select('#network').textContent = network + ' · ' + order.chainId;
  const currency = document.createElement('span');
  currency.textContent = unit;
  select('#amount').replaceChildren(order.amount + ' ', currency);
  if (ethereum) {
    select('#asset-label').textContent = 'Circle USDC';
    select('#terms').textContent = signing
      ? 'You are the seller. Signing sets your price for this buyer. No gas or USDC is required to sign. Keep your item until funding is finalized.'
      : 'Real USDC. Ethereum gas is paid in ETH. JJSKIN charges no fee. Funds stay locked until verified settlement or a joint resolution.';
  }
  select('h1').textContent = 'Steam offer #' + order.id;
  for (const id of ['item', 'buyer', 'seller', 'contract', 'token'] as const)
    select('#' + id).textContent = order[id] ?? '';
  if (ethereum) select('#item').textContent = 'CS2 asset #' + order.assets[0];
  select('#expiry').textContent = ethereum
    ? ''
    : 'Review expires at ' + new Date(expires).toLocaleTimeString() + '.';
  if (signing && order.fundBy) {
    select('#expiry').textContent =
      'Quote valid until ' + new Date(order.fundBy * 1000).toLocaleString() + '.';
  }
  select('section').hidden = false;

  function quoteSigned() {
    stop('Quote signed. Wait for a finalized deposit before accepting the offer.');
    select('#expiry').textContent = '';
  }
  return { network, display, receipt, quoteSigned };
}
export { status, action };
