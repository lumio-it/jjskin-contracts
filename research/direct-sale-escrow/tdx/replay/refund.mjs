// A private recovery record supplies the order. The imported file supplies evidence only.
import { createPublicClient, custom, getAddress } from 'viem';
import { ethereumDeployment, pinnedReceipt } from '../../extension/ethereum.mjs';
import { restoreOpening, selectObserver, settlementCall } from '../permissionless/client.ts';
import { registryPins } from './registry-checkout.mjs';
import { checkoutFees } from './wallet-checkout.mjs';
import { readPaymentReceipt } from './seller-payment.mjs';

export async function reviewRefund(provider, digest, opening, packet, pins = ethereumDeployment) {
  if (!pinnedReceipt(digest, pins) || pins.kind !== 'tdx') throw Error('Unpinned order');
  const { receipt, signer, header, certificateSha256 } = packet;
  if (
    receipt?.outcome !== 'failed' ||
    receipt.buyerView !== true ||
    receipt.evidence?.tradeId !== '0'
  )
    throw Error('Expected a failed Steam offer');
  const deployment = registryPins(pins);
  const { order } = restoreOpening(opening, deployment, digest);
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom(provider, { retryCount: 0 }),
  });
  const funded = await readPaymentReceipt(provider, digest, pins);
  if (funded.stage !== 'funded' || getAddress(funded.buyer) !== order.buyer)
    throw Error('No finalized buyer deposit');
  const observer = await selectObserver(client, deployment, getAddress(signer), header);
  if (
    observer.certificateSha256 !== certificateSha256 ||
    observer.anchor.timestamp !== receipt.evidence.requestStartedAt
  )
    throw Error('Wrong observer or anchor');
  const call = await settlementCall(client, deployment, opening, digest, receipt, observer);
  const fees = await checkoutFees(
    client,
    'settle',
    { account: order.buyer, ...call },
    pins.maxFeePerGasWei,
  );
  return { from: order.buyer, chainId: '0x1', value: '0x0', ...call, ...fees };
}
