// Pure Steam-to-Ethereum conversion. Only the caller supplies the trusted deployment and order ID.
import {
  type Address,
  type Hex,
  concatHex,
  getAddress,
  hashTypedData,
  isAddressEqual,
  numberToHex,
  sha256,
  stringToHex,
  zeroAddress,
} from 'viem';
import { z } from 'zod';
import { validUnits } from '../../extension/domain/usdc.ts';
import { orderMessage, quoteMessages } from '../replay/quote.mjs';

export const READ_WINDOW_SECONDS = 300;
const aliasKind = { account: 1, offer: 2, asset: 3, trade: 4 } as const;
export const signatureSchema = z
  .string()
  .regex(/^0x[\da-fA-F]{130}$/)
  .transform((s) => s as Hex);

export const nonzeroWord = z
  .string()
  .regex(/^0x[\da-fA-F]{64}$/)
  .refine((s) => BigInt(s) !== 0n);
const address = z
  .string()
  .transform((s) => getAddress(s))
  .refine((s) => s !== zeroAddress);
const id = z
  .string()
  .regex(/^[1-9]\d{0,19}$/)
  .refine((s) => BigInt(s) < 1n << 64n);
export const timestamp = z.int().positive();
const intentSchema = z.strictObject({
  offer: id,
  units: z.string().refine(validUnits),
  buyer: address,
  seller: address,
  escrow: address,
  deadline: timestamp,
  challenge: z
    .string()
    .regex(/^[a-f\d]{64}$/)
    .refine((s) => BigInt('0x' + s) > 0n),
});
const termsSchema = z.strictObject({
  buyerSteamId: id,
  sellerSteamId: id,
  assetIds: z.array(id).min(1).max(64),
  intent: intentSchema,
});
type Terms = z.output<typeof termsSchema>;
const openingSchema = termsSchema.extend({
  started: timestamp,
  observed: timestamp,
  expiry: timestamp,
  orderId: nonzeroWord,
});
export const actionSchema = z.union([
  z.strictObject({ pending: intentSchema }),
  z.strictObject({ settle: openingSchema }),
]);
export type Opening = z.output<typeof openingSchema>;
export type Deployment = Readonly<{
  escrow: Address;
  registry: Address;
  escrowCodeHash: Hex;
  registryCodeHash: Hex;
  workload: Hex;
}>;

const u64 = (value: string) => numberToHex(BigInt(value), { size: 8 });
const ascending = (a: bigint, b: bigint) => (a < b ? -1 : a > b ? 1 : 0);

function validateTerms({ buyerSteamId, sellerSteamId, assetIds, intent }: Terms, escrow: Address) {
  if (
    !isAddressEqual(escrow, intent.escrow) ||
    intent.buyer === intent.seller ||
    buyerSteamId === sellerSteamId ||
    assetIds.some((id, i) => i > 0 && BigInt(id) <= BigInt(assetIds[i - 1]!))
  )
    throw Error('Invalid opening');
}

function validateOpening(opening: Opening, escrow: Address) {
  validateTerms(opening, escrow);
  const { started, observed, expiry, intent } = opening;
  if (
    started > observed ||
    observed - started > READ_WINDOW_SECONDS ||
    intent.deadline <= observed ||
    expiry < intent.deadline
  )
    throw Error('Invalid opening');
}

// The salt is stable across observer restarts. Match identity.rs and pending.rs byte for byte.
function offerSalt({ buyerSteamId, sellerSteamId, assetIds, intent }: Terms, registry: Address) {
  const scope = sha256(
    concatHex([
      stringToHex('JJSKIN/TDX/opening/v1'),
      numberToHex(1, { size: 32 }),
      registry,
      u64(buyerSteamId),
      u64(sellerSteamId),
      ...assetIds.map(u64),
    ]),
  );
  return sha256(concatHex([scope, u64(intent.offer)]));
}

function alias(salt: Hex, kind: keyof typeof aliasKind, value: string) {
  const digest = sha256(
    concatHex([
      stringToHex('sapphire-steam-test/v1'),
      salt,
      numberToHex(aliasKind[kind], { size: 1 }),
      u64(value),
    ]),
  );
  return BigInt(digest.slice(0, 18)); // First eight bytes as a uint64.
}

// Match the Rust observer's trade commitment to the actual GetTradeOffer trade ID.
export function tradeAlias(opening: Opening, registry: Address, trade: string) {
  const value = alias(offerSalt(opening, registry), 'trade', id.parse(trade));
  if (value === 0n) throw Error('Invalid trade alias');
  return value.toString();
}

function toOrder(opening: Terms, registry: Address) {
  const { intent, sellerSteamId, buyerSteamId, assetIds } = opening;
  const salt = offerSalt(opening, registry);
  const order = {
    seller: intent.seller,
    buyer: intent.buyer,
    sellerSteamId: alias(salt, 'account', sellerSteamId),
    buyerSteamId: alias(salt, 'account', buyerSteamId),
    offerId: alias(salt, 'offer', intent.offer),
    assetIds: assetIds.map((v) => alias(salt, 'asset', v)).sort(ascending),
    amount: BigInt(intent.units),
    nonce: ('0x' + intent.challenge) as Hex,
    fundBy: BigInt(intent.deadline),
  };
  if (
    order.offerId === 0n ||
    order.buyerSteamId === 0n ||
    order.sellerSteamId === 0n ||
    order.buyerSteamId === order.sellerSteamId ||
    order.assetIds[0] === 0n ||
    new Set(order.assetIds).size !== order.assetIds.length
  )
    throw Error('Invalid aliases');
  return order;
}

export type Order = ReturnType<typeof toOrder>;

// Neither the observer's timestamps nor its signature participate in the order ID.
export function expectedSale(input: unknown, deployment: Pick<Deployment, 'registry' | 'escrow'>) {
  const terms = termsSchema.parse(input);
  validateTerms(terms, deployment.escrow);
  return orderMessage(deployment.escrow, toOrder(terms, deployment.registry), 1);
}

export function expectedOrderId(
  input: unknown,
  deployment: Pick<Deployment, 'registry' | 'escrow'>,
) {
  return hashTypedData(expectedSale(input, deployment));
}

function bindOpening(opening: Opening, deployment: Deployment, expectedOrder: Hex) {
  validateOpening(opening, deployment.escrow);
  const order = toOrder(opening, deployment.registry);
  const { started, observed } = opening;
  const { orderId, statement } = quoteMessages(
    { escrow: deployment.escrow, order, started, observed },
    1,
  );
  if (orderId !== opening.orderId || orderId !== expectedOrder) throw Error('Order mismatch');
  return { opening, order, orderId, statement };
}

export function restoreOpening(input: unknown, deployment: Deployment, expectedOrder: Hex) {
  return bindOpening(openingSchema.parse(input), deployment, expectedOrder);
}

const pendingSchema = z.object({ opening: openingSchema, signature: signatureSchema });

export function pendingOffer(input: unknown, deployment: Deployment, expectedOrder: Hex) {
  const { opening, signature } = pendingSchema.parse(input);
  return { ...bindOpening(opening, deployment, expectedOrder), signature };
}

// Same numeric tags as the Solidity Outcome enum. A live offer has no terminal signature.
const outcomeCode = { delivered: 1, failed: 2, reversed: 3 } as const;
const optionalTimestamp = z.int().nonnegative().transform(BigInt);
const terminal = z.object({
  orderId: nonzeroWord,
  signature: signatureSchema,
  outcome: z.enum(['delivered', 'failed', 'reversed']),
  evidence: z.strictObject({
    offerId: id.transform(BigInt),
    tradeId: z.union([id, z.literal('0')]).transform(BigInt),
    tradeStartedAt: optionalTimestamp,
    requestStartedAt: timestamp.transform(BigInt),
    observedAt: timestamp.transform(BigInt),
    protectionEndsAt: optionalTimestamp,
    outcome: z.int().min(1).max(3),
  }),
});

export function terminalEvidence(receipt: unknown, fundedId: Hex, offerId: bigint) {
  const { orderId, outcome, evidence, signature } = terminal.parse(receipt);
  const duration = evidence.observedAt - evidence.requestStartedAt;
  if (
    orderId !== fundedId ||
    evidence.offerId !== offerId ||
    outcomeCode[outcome] !== evidence.outcome ||
    duration < 0n ||
    duration > BigInt(READ_WINDOW_SECONDS)
  )
    throw Error('Mismatched evidence');
  return { evidence, signature };
}
