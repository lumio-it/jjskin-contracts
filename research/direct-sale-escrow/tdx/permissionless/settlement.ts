// Both escrow generations use the same terminal evidence. Each version supplies
// its own proof verifier. This module only prepares a simulated contract call.
import {
  type Address,
  type Hex,
  type PublicClient,
  encodeFunctionData,
  isAddressEqual,
  parseAbi,
} from 'viem';
import { type Deployment, type Order, restoreOpening, terminalEvidence } from './orders.ts';

export const settlementFunctions = [
  'struct SteamEvidence { uint64 offerId; uint64 tradeId; uint64 tradeStartedAt; uint64 requestStartedAt; uint64 observedAt; uint64 protectionEndsAt; uint8 outcome; }',
  'function escrows(bytes32) view returns (address,uint96,address,uint8,uint64,uint64)',
  'function hashEvidence(bytes32,SteamEvidence) view returns (bytes32)',
  'function settle(bytes32,SteamEvidence,bytes)',
] as const;
const abi = parseAbi(settlementFunctions);
type Chain = Pick<PublicClient, 'getChainId' | 'readContract' | 'call'>;
type Observer = { proof: (statement: Hex, signature: Hex) => Promise<Hex> };

export async function simulate(chain: Chain, to: Address, data: Hex, account?: Address) {
  if ((await chain.getChainId()) !== 1) throw Error('Wrong chain');
  await chain.call({ to, data, account });
  return { to, data };
}

const BOUND = 1; // SteamTradeEscrow.State.Bound

async function checkFundedOrder(
  chain: Chain,
  escrow: Address,
  fundedId: Hex,
  order: Order,
  requestStartedAt: bigint,
) {
  const [seller, amount, buyer, state, boundAt, offerId] = await chain.readContract({
    abi,
    address: escrow,
    functionName: 'escrows',
    args: [fundedId],
  });
  if (
    state !== BOUND ||
    !isAddressEqual(seller, order.seller) ||
    !isAddressEqual(buyer, order.buyer) ||
    offerId !== order.offerId ||
    amount !== order.amount ||
    boundAt === 0n ||
    boundAt > requestStartedAt
  )
    throw Error('Order is not funded');
}

// Recompute from the original order and ask the pinned escrow for the typed hash.
// The submitter gets calldata only. Simulate it just before wallet submission.
export async function settlementCall(
  chain: Chain,
  deployment: Deployment,
  opening: unknown,
  fundedId: Hex,
  receipt: unknown,
  observer: Observer,
) {
  const { order } = restoreOpening(opening, deployment, fundedId);
  const { evidence, signature } = terminalEvidence(receipt, fundedId, order.offerId);
  await checkFundedOrder(chain, deployment.escrow, fundedId, order, evidence.requestStartedAt);
  const digest = await chain.readContract({
    abi,
    address: deployment.escrow,
    functionName: 'hashEvidence',
    args: [fundedId, evidence],
  });
  const proof = await observer.proof(digest, signature);
  const data = encodeFunctionData({
    abi,
    functionName: 'settle',
    args: [fundedId, evidence, proof],
  });
  return simulate(chain, deployment.escrow, data);
}
