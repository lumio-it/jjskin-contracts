import { type Address, type Hex, type PublicClient, numberToHex } from 'viem';
import { checkoutGas } from '../domain/ethereum.ts';

export class CheckoutError extends Error {}

// MetaMask extension connections can reject eth_maxPriorityFeePerGas (-32601).
// Use the median of five per-block median tips so a single spike cannot set it.
async function priorityFee(client: PublicClient) {
  const history = await client.getFeeHistory({
    blockCount: 5,
    blockTag: 'latest',
    rewardPercentiles: [50],
  });
  const rewards = history.reward;
  const invalid = 'Wallet fee history is incomplete. Check the Ethereum network and retry.';
  if (rewards?.length !== 5) throw new CheckoutError(invalid);
  const tips = rewards.map((row) => {
    const [tip] = row;
    if (row.length !== 1 || typeof tip !== 'bigint' || tip < 0n) throw new CheckoutError(invalid);
    return tip;
  });
  return tips.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))[2]!;
}

// Only the reviewed build sets the fee ceiling. A quote cannot change it.
export async function checkoutFees(
  client: PublicClient,
  stage: keyof typeof checkoutGas,
  transaction: Readonly<{ account: Address; to: Address; data: Hex }>,
  cap: number,
) {
  const message = 'Network costs exceed the reviewed fee limit. Wait and refresh the quote.';
  if (!Number.isSafeInteger(cap) || cap <= 0)
    throw new CheckoutError('Missing reviewed fee limit.');
  const maxFee = BigInt(cap);
  const gas = checkoutGas[stage];
  if (typeof gas !== 'bigint') throw new CheckoutError('Unknown checkout step.');
  const [head, priority, estimate] = await Promise.all([
    client.getBlock({ blockTag: 'latest' }),
    priorityFee(client),
    client.estimateGas(transaction),
  ]);
  if (typeof head.baseFeePerGas !== 'bigint' || head.baseFeePerGas + priority > maxFee)
    throw new CheckoutError(message);
  if (typeof estimate !== 'bigint' || estimate <= 0n || estimate > gas)
    throw new CheckoutError('Transaction exceeds the reviewed gas limit.');
  return {
    gas: numberToHex(gas),
    maxFeePerGas: numberToHex(maxFee),
    maxPriorityFeePerGas: numberToHex(priority),
  };
}
