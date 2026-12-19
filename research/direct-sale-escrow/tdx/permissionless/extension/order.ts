import {
  type Address,
  type Hex,
  getAddress,
  hashTypedData,
  isAddressEqual,
  parseAbi,
  verifyTypedData,
  type PublicClient,
} from 'viem';
import { z } from 'zod';
import { isAccount, isId } from '../../../extension/domain/offer.ts';
import {
  verifierVersion,
  versionedQuote,
} from '../../../extension/infrastructure/verifier-policy.ts';
import { expectedSale, signatureSchema, nonzeroWord } from '../orders.ts';
import { checkedDeployment, type Release, type Terms } from '../r7-client.ts';
import { circleUSDC } from '../../../extension/domain/ethereum.ts';

export type Config = Readonly<{
  release: Release;
  terms: Terms;
  orderId: Hex;
  deploymentBlock: number;
  maxFeePerGasWei: number;
  item: string;
  classId: string;
  mode: 'fork' | 'mainnet';
}>;

export const orderAbi = parseAbi([
  'struct Order { address seller; address buyer; uint64 sellerSteamId; uint64 buyerSteamId; uint64 offerId; uint64[] assetIds; uint96 amount; bytes32 nonce; uint64 fundBy; }',
  'function hashQuote(Order,bytes32) view returns (bytes32)',
  'function hashOrder(Order) view returns (bytes32)',
  'function usedOffer(address,uint64) view returns (bool)',
  'function usedNonce(address,bytes32) view returns (bool)',
  'function escrows(bytes32) view returns (address,uint96,address,uint8,uint64,uint64)',
  'function policies(bytes32) view returns (bytes32,uint64,uint64)',
  'event FundedAndBound(bytes32 indexed orderId,address indexed seller,address indexed buyer,uint96 amount,uint64 offerId)',
  'event Resolved(bytes32 indexed orderId,uint8 state,uint64 indexed tradeId)',
]);

export function intended(config: Config) {
  const { terms, release, orderId, item, deploymentBlock, maxFeePerGasWei, mode } = config;
  const sale = expectedSale(terms, release);
  const order = sale.message;
  const version = verifierVersion(release);
  const parties = [order.buyer, order.seller, release.escrow, release.registry, circleUSDC].map(
    (a) => getAddress(a),
  );
  if (
    new Set(parties).size !== parties.length ||
    parties.some((a) => BigInt(a) === 0n) ||
    !isAccount(terms.buyerSteamId) ||
    !isAccount(terms.sellerSteamId) ||
    !Number.isSafeInteger(deploymentBlock) ||
    deploymentBlock <= 0 ||
    !Number.isSafeInteger(maxFeePerGasWei) ||
    maxFeePerGasWei <= 0 ||
    !['fork', 'mainnet'].includes(mode) ||
    !item.trim() ||
    !isId(config.classId) ||
    item.length > 96 ||
    terms.assetIds.length !== 1 ||
    terms.intent.units !== '1000000' ||
    hashTypedData(sale) !== orderId
  )
    throw Error('Invalid refund test order');
  nonzeroWord.parse(release.escrowCodeHash);
  nonzeroWord.parse(release.registryCodeHash);
  const quote = versionedQuote(release.escrow, order, version, release);
  return { order, version, quote };
}

export async function checkQuote(config: Config, raw: unknown) {
  const { order, version, quote } = intended(config);
  const { signature } = z
    .strictObject({
      orderId: z.literal(config.orderId),
      version: z.literal(version),
      signature: signatureSchema,
    })
    .parse(raw);
  if (!(await verifyTypedData({ ...quote, address: order.seller, signature })))
    throw Error('Wrong seller quote');
  return signature;
}

export async function inspectOrder(chain: PublicClient, config: Config) {
  const { release, orderId } = config;
  const { order, quote, version } = intended(config);
  if ((await chain.getChainId()) !== 1) throw Error('Wrong network');
  const head = await chain.getBlock({ blockTag: 'latest' });
  if (
    head.number < BigInt(config.deploymentBlock) ||
    (config.mode === 'mainnet' && Math.abs(Number(head.timestamp) - Date.now() / 1000) > 120)
  )
    throw Error('Stale wallet');
  const ref = { abi: orderAbi, address: release.escrow, blockNumber: head.number };
  const [row, policy, hash, authorization] = await Promise.all([
    chain.readContract({ ...ref, functionName: 'escrows', args: [orderId] }),
    chain.readContract({ ...ref, functionName: 'policies', args: [orderId] }),
    chain.readContract({ ...ref, functionName: 'hashOrder', args: [order] }),
    chain.readContract({ ...ref, functionName: 'hashQuote', args: [order, version] }),
    checkedDeployment(chain, release, head),
  ]);
  if (hash !== orderId || authorization !== hashTypedData(quote))
    throw Error('Wrong order or version');
  const [seller, amount, buyer, state, bound, offer] = row;
  if (state === 0) {
    const used = (address: Address) =>
      chain.readContract({ ...ref, functionName: 'usedOffer', args: [address, order.offerId] });
    if (
      head.timestamp >= order.fundBy ||
      (
        await Promise.all([
          used(order.seller),
          used(order.buyer),
          chain.readContract({
            ...ref,
            functionName: 'usedNonce',
            args: [order.seller, order.nonce],
          }),
        ])
      ).some(Boolean)
    )
      throw Error('Expired or already used offer');
  } else if (
    !isAddressEqual(seller, order.seller) ||
    !isAddressEqual(buyer, order.buyer) ||
    amount !== order.amount ||
    offer !== order.offerId ||
    bound === 0n ||
    policy[0] !== version ||
    policy[1] !== 0n ||
    policy[2] !== 0n
  )
    throw Error('Order changed');
  return { head, state, bound };
}
