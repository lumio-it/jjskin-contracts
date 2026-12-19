import encodeQR from 'qr';
import { classThumbnail, itemPreview } from '../../../extension/ui/item-view.ts';
import { qr } from '../../../extension/ui/receipt-view.ts';
import { circleUSDC } from '../../../extension/domain/ethereum.ts';
import { type Config, intended } from './order.ts';

export const element = (id: string) => document.getElementById(id)!;
export function message(text: string, hint = '') {
  element('status').textContent = text;
  element('prompt').textContent = hint;
  element('prompt').hidden = !hint;
}
const phases = ['quote', 'pay', 'refund'] as const;
export function progress(current: (typeof phases)[number] | 'refunded' | 'released') {
  const steps = document.querySelectorAll('ol li');
  const finished = current === 'refunded' || current === 'released';
  const index = finished ? steps.length : phases.indexOf(current);
  element('outcome').textContent = current === 'released' ? 'Paid' : 'Refund';
  steps.forEach((el, i) => {
    const done = i < index;
    const label = el.querySelector('span:not([aria-hidden])')!.textContent;
    el.classList.toggle('complete', done);
    el.setAttribute('aria-label', label + (done ? ' complete' : ''));
    if (i === index) el.setAttribute('aria-current', 'step');
    else el.removeAttribute('aria-current');
  });
}
export function showOrder(config: Config) {
  const { mode, terms, release, orderId } = config;
  const { order, version } = intended(config);
  const address = release.escrow;
  itemPreview(element('item'), { name: config.item, src: classThumbnail(config.classId) });
  for (const [id, value] of Object.entries({
    network: mode === 'fork' ? 'Local fork · Test only' : 'Ethereum mainnet',
    offer: 'Steam offer #' + terms.intent.offer,
    asset: terms.assetIds.join(', '),
    buyer: order.buyer,
    seller: order.seller,
    contract: address,
    'short-contract': address.slice(0, 6) + '…' + address.slice(-4),
    token: circleUSDC,
    digest: orderId,
    registry: release.registry,
    version,
    deadline: new Date(terms.intent.deadline * 1000).toUTCString(),
  }))
    element(id).textContent = value;
  if (mode === 'mainnet') verifyContract(address);
}
function verifyContract(address: string) {
  const reference = 'https://etherscan.io/address/' + address;
  (element('contract-link') as HTMLAnchorElement).href = reference;
  const container = element('verify');
  const matrix = encodeQR(reference, 'raw', { border: 4, ecc: 'medium' }).map((line) =>
    line.map(Number).join(''),
  );
  container.prepend(qr(matrix, 'View contract on Etherscan', 144));
  container.hidden = false;
  const copy = element('copy') as HTMLButtonElement;
  copy.addEventListener('click', async (event) => {
    if (!event.isTrusted || copy.disabled) return;
    copy.disabled = true;
    try {
      await navigator.clipboard.writeText(address);
      copy.textContent = 'Address copied';
    } catch {
      copy.textContent = 'Select address below';
    }
    setTimeout(() => {
      copy.disabled = false;
      copy.textContent = 'Copy contract';
    }, 2000);
  });
}
