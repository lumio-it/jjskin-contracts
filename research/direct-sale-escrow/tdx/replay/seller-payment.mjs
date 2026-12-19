// Both traders can reopen the public receipt using the pinned order digest.
// Only a checked seller quote can associate that receipt with a Steam offer.
import {
  createPublicClient,
  custom,
  erc20Abi,
  getAbiItem,
  isAddressEqual,
  parseEventLogs,
} from 'viem';
import {
  circleUSDC,
  ethereumDeployment,
  matchesPinnedOrder,
  pinnedReceipt,
} from '../../extension/ethereum.mjs';
import { escrowAbi } from './escrow-abi.mjs';
import { checkRuntime, verifySellerReceipt, verifyDepositEvents } from './wallet-checkout.mjs';

import { display } from '../../exchange/protocol.mjs';
import { checkAuthority } from './registry-checkout.mjs';
function check(ok) {
  if (!ok) throw Error('Payment could not be verified.');
}

export async function sellerPayment(provider, record, signature, deployment = ethereumDeployment) {
  await verifySellerReceipt(record, signature, deployment);
  const result = await paymentAtFinality(
    provider,
    record.order.digest,
    deployment,
    record.checkout.deal.order,
  );
  if (result.stage === 'waiting') return result;
  const { buyer, seller, ...payment } = result;
  check(isAddressEqual(buyer, record.order.buyer) && isAddressEqual(seller, record.order.seller));
  return payment;
}

// A known digest only selects an already pinned order. No Steam identifiers,
// wallet permissions, signatures, storage or price service are needed here.
export async function readPaymentReceipt(
  provider,
  orderId,
  deployment = ethereumDeployment,
  fundingHash,
) {
  return paymentAtFinality(provider, orderId, deployment, undefined, fundingHash);
}

async function paymentAtFinality(provider, orderId, deployment, signedOrder, fundingHash) {
  check(pinnedReceipt(orderId, deployment));
  const { escrow, verifier } = deployment;
  const client = createPublicClient({
    transport: custom(provider, { retryCount: 0 }),
    cacheTime: 0,
  });
  check((await client.getChainId()) === 1);
  const block = await client.getBlock({ blockTag: 'finalized' });
  const blockNumber = block.number;
  check(blockNumber > 0n);
  await checkRuntime(client, blockNumber, deployment);
  const read = (functionName, args = []) =>
    client.readContract({ address: escrow, abi: escrowAbi, functionName, args, blockNumber });
  const [row, token, adapter] = await Promise.all([
    read('escrows', [orderId]),
    read('paymentToken'),
    read('steamVerifier'),
    checkAuthority(client, blockNumber, deployment),
  ]);
  check(isAddressEqual(token, circleUSDC) && isAddressEqual(adapter, verifier));
  const [seller, units, buyer, state, boundAt, offer] = row;
  if (state === 0) return { stage: 'waiting' };
  if (signedOrder)
    check(offer === BigInt(signedOrder.offerId) && units === BigInt(signedOrder.amount));
  check(
    [1, 2, 3].includes(state) &&
      units > 0n &&
      offer > 0n &&
      boundAt > 0n &&
      boundAt <= block.timestamp &&
      matchesPinnedOrder(
        {
          chainId: 1,
          digest: orderId,
          contract: escrow,
          token: circleUSDC,
          seller,
          buyer,
          amount: display(units),
        },
        deployment,
      ),
  );
  const eventName = state === 1 ? 'FundedAndBound' : 'Resolved';
  const event = getAbiItem({ abi: escrowAbi, name: eventName });
  const floor = BigInt(deployment.deploymentBlock ?? 0);
  // Keep each query within 10,000 blocks. An unavailable log cannot stand in
  // for a receipt, even if the escrow row has the expected state.
  let entry;
  let receipt;
  // A wallet hash is a lookup hint, never evidence of payment. Match the
  // exact receipt and canonical block below, including both transfer events.
  // After settlement the original deposit cannot identify the resolution.
  if (state === 1 && fundingHash !== undefined) {
    check(typeof fundingHash === 'string' && /^0x[0-9a-f]{64}$/i.test(fundingHash));
    receipt = await client.getTransactionReceipt({ hash: fundingHash });
    check(receipt.transactionHash === fundingHash && receipt.blockNumber >= floor);
    const events = parseEventLogs({
      abi: escrowAbi,
      eventName,
      strict: true,
      logs: receipt.logs.filter((log) => isAddressEqual(log.address, escrow)),
    });
    check(events.length === 1 && events[0].transactionHash === fundingHash);
    entry = events[0];
  }
  for (let end = blockNumber, i = 0; i < 8 && !entry; i++) {
    if (end < floor) break;
    const start = end > floor + 9999n ? end - 9999n : floor;
    const rows = await client.getLogs({
      address: escrow,
      event,
      args: { orderId },
      fromBlock: start,
      toBlock: end,
      strict: true,
    });
    check(rows.length <= 1);
    entry = rows[0];
    if (start === floor) break;
    end = start - 1n;
  }
  check(
    entry && !entry.removed && entry.args.orderId === orderId && entry.blockNumber <= blockNumber,
  );
  receipt ??= await client.getTransactionReceipt({ hash: entry.transactionHash });
  const mined = await client.getBlock({ blockNumber: entry.blockNumber });
  check(
    receipt.status === 'success' &&
      receipt.transactionHash === entry.transactionHash &&
      receipt.blockNumber === entry.blockNumber &&
      receipt.blockHash === entry.blockHash &&
      receipt.blockHash === mined.hash,
  );
  if (state === 1) {
    check(mined.timestamp === boundAt);
    verifyDepositEvents(
      receipt,
      { escrow, orderId, order: { seller, buyer, offerId: offer, amount: units } },
      circleUSDC,
    );
    const head = await client.readContract({
      address: escrow,
      abi: escrowAbi,
      functionName: 'escrows',
      args: [orderId],
    });
    check(head[3] === 1);
    const locked = await client.readContract({
      address: circleUSDC,
      abi: erc20Abi,
      functionName: 'balanceOf',
      args: [escrow],
      blockNumber,
    });
    check(locked >= units);
  } else {
    const resolutions = parseEventLogs({
      abi: escrowAbi,
      eventName: 'Resolved',
      strict: true,
      logs: receipt.logs.filter((log) => isAddressEqual(log.address, escrow)),
    });
    check(
      resolutions.length === 1 &&
        resolutions[0].args.orderId === orderId &&
        resolutions[0].args.state === state &&
        entry.args.state === state,
    );
    const transfers = parseEventLogs({
      abi: erc20Abi,
      eventName: 'Transfer',
      strict: true,
      logs: receipt.logs.filter((log) => isAddressEqual(log.address, circleUSDC)),
    });
    const transfer = transfers[0]?.args;
    check(
      transfers.length === 1 &&
        transfer.value === units &&
        isAddressEqual(transfer.from, escrow) &&
        isAddressEqual(transfer.to, state === 2 ? seller : buyer),
    );
  }
  check((await client.getBlock({ blockNumber })).hash === block.hash);
  return {
    stage: ['waiting', 'funded', 'released', 'refunded'][state],
    buyer,
    seller,
    amount: display(units),
    hash: entry.transactionHash,
    block: String(entry.blockNumber),
  };
}
