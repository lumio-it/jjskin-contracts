import { type PublicClient, erc20Abi, getAbiItem, isAddressEqual, parseEventLogs } from 'viem';
import { circleUSDC } from '../../../extension/domain/ethereum.ts';
import { r7Abi as orderAbi } from '../r7-abi.ts';
import { intended, type Config, inspectOrder } from './order.ts';

// Rust timestamps the authenticated reply in wall time. The escrow can simulate
// that read only once the relevant RPC has mined a block at or after it.
export async function waitForObservation(chain: Pick<PublicClient, 'getBlock'>, observed: bigint) {
  const deadline = Date.now() + 60000;
  while (true) {
    const head = await chain.getBlock({ blockTag: 'latest' });
    if (head.timestamp >= observed) return;
    if (observed - head.timestamp > 60n || Date.now() >= deadline)
      throw Error('Ethereum time is behind the observation');
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
}

// The latest state can stop another submission. Only finalized events establish a payment.
export async function paymentState(chain: PublicClient, config: Config) {
  const { head, state, bound } = await inspectOrder(chain, config);
  if (state === 0) return { phase: 'open' } as const;
  const {
    orderId,
    release: { escrow },
    deploymentBlock,
  } = config;
  const { order } = intended(config);
  const finalized = await chain.getBlock({ blockTag: 'finalized' });
  if (finalized.number > head.number) throw Error('Inconsistent chain head');
  const waiting = { phase: 'confirming', deposit: state === 1 } as const;
  if (finalized.number < BigInt(deploymentBlock)) return waiting;
  const row = await chain.readContract({
    address: escrow,
    abi: orderAbi,
    functionName: 'escrows',
    args: [orderId],
    blockNumber: finalized.number,
  });
  if (row[3] !== state) return waiting;
  const entry = state === 1 ? 'FundedAndBound' : 'Resolved';
  const query = {
    address: escrow,
    args: { orderId },
    fromBlock: BigInt(deploymentBlock),
    toBlock: finalized.number,
    strict: true,
  } as const;
  const matches =
    entry === 'FundedAndBound'
      ? await chain.getLogs({
          ...query,
          event: getAbiItem({ abi: orderAbi, name: 'FundedAndBound' }),
        })
      : await chain.getLogs({ ...query, event: getAbiItem({ abi: orderAbi, name: 'Resolved' }) });
  const log = matches[0];
  if (
    matches.length !== 1 ||
    !log ||
    log.removed ||
    log.args.orderId !== orderId ||
    log.blockNumber > finalized.number
  )
    throw Error('Missing escrow receipt');
  const [receipt, mined] = await Promise.all([
    chain.getTransactionReceipt({ hash: log.transactionHash }),
    chain.getBlock({ blockNumber: log.blockNumber }),
  ]);
  if (
    receipt.status !== 'success' ||
    receipt.blockHash !== mined.hash ||
    log.blockHash !== mined.hash ||
    receipt.transactionHash !== log.transactionHash ||
    receipt.blockNumber !== mined.number
  )
    throw Error('Unconfirmed receipt');
  const logs = receipt.logs.filter((l) => isAddressEqual(l.address, escrow));
  const events = parseEventLogs({ abi: orderAbi, logs, eventName: entry, strict: true });
  const record = events[0];
  if (
    events.length !== 1 ||
    !record ||
    record.args.orderId !== orderId ||
    (record.eventName === 'FundedAndBound'
      ? mined.timestamp !== bound ||
        record.args.offerId !== order.offerId ||
        record.args.amount !== order.amount ||
        !isAddressEqual(record.args.buyer, order.buyer) ||
        !isAddressEqual(record.args.seller, order.seller)
      : record.args.state !== state)
  )
    throw Error('Wrong escrow event');
  const transfers = parseEventLogs({
    abi: erc20Abi,
    eventName: 'Transfer',
    logs: receipt.logs.filter((l) => isAddressEqual(l.address, circleUSDC)),
    strict: true,
  });
  const payment = transfers[0]?.args;
  if (
    transfers.length !== 1 ||
    !payment ||
    payment.value !== order.amount ||
    !isAddressEqual(payment.from, state === 1 ? order.buyer : escrow) ||
    !isAddressEqual(payment.to, state === 1 ? escrow : state === 3 ? order.buyer : order.seller)
  )
    throw Error('Wrong USDC transfer');
  if (state === 1) {
    const balance = await chain.readContract({
      address: circleUSDC,
      abi: erc20Abi,
      functionName: 'balanceOf',
      args: [escrow],
      blockNumber: finalized.number,
    });
    if (balance < order.amount) throw Error('Missing collateral');
  }
  if ((await chain.getBlock({ blockNumber: finalized.number })).hash !== finalized.hash)
    throw Error('Chain changed');
  return {
    phase: state === 1 ? 'funded' : state === 3 ? 'refunded' : 'released',
    hash: receipt.transactionHash,
  } as const;
}
