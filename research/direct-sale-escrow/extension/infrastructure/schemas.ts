import { z } from 'zod';
import { isAccount, isId, type Room } from '../domain/offer.ts';
import { isRoom } from './tab-update.ts';
import type { Request } from '../application/messages.ts';
import type { Confirmation, Draft, LocalOrder, EscrowOrder } from '../domain/receipt.ts';

const id = z.string().refine(isId);
const account = z.string().refine(isAccount);
const role = z.enum(['buyer', 'seller']);
const address = z.string().regex(/^0x[a-f0-9]{40}$/i);
const digest = z.string().regex(/^0x[a-f0-9]{64}$/i);
const text = z.string().min(1).max(256);
const timestamp = z.int().positive();
const assets = z
  .array(id)
  .min(1)
  .max(64)
  .refine((values) => new Set(values).size === values.length);
export const roomSchema = z.custom<Room>(isRoom);
export const discussionSchema = z.object({
  room: roomSchema,
  role,
  tabId: z.int().nonnegative(),
  until: timestamp,
});
const command = z.union([
  z.strictObject({ stage: z.literal('checkout'), id, orderId: digest }),
  z.strictObject({
    stage: z.enum(['sign', 'approve', 'fund']),
    id,
    orderId: digest,
    units: z.string().regex(/^[1-9]\d*$/),
    contract: address,
    token: address,
    chainId: z.literal(31337),
  }),
]) satisfies z.ZodType<Confirmation>;

export const requestSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('marketplace-order'), id, viewer: account.optional() }),
  z.strictObject({ type: z.literal('listings'), id, assets, seller: account }),
  z.strictObject({
    type: z.literal('reference-prices'),
    names: z.array(z.string().max(256).nullable()).min(1).max(256),
  }),
  z.strictObject({ type: z.literal('inbox'), rooms: z.array(roomSchema).max(128) }),
  z.strictObject({ type: z.literal('discuss'), room: roomSchema }),
  z.strictObject({ type: z.literal('review') }),
  z.strictObject({ type: z.literal('confirm'), command }),
]) satisfies z.ZodType<Request>;

const terms = { amount: z.string().regex(/^\d+\.\d{2,6}$/), assets, role };
const receipt = {
  ...terms,
  id,
  digest,
  closed: z.boolean(),
  contract: address,
  token: address,
  buyer: address,
  seller: address,
  reference: z.string(),
  matrix: z
    .array(z.string().regex(/^[01]{1,256}$/))
    .min(1)
    .max(256)
    .refine((matrix) => matrix.every((row) => row.length === matrix.length)),
  fundBy: timestamp.optional(),
  protectionEnd: timestamp.optional(),
};
const draft = z.object({
  ...terms,
  chainId: z.literal(31337),
  stage: z.literal('draft'),
  partner: account,
}) satisfies z.ZodType<Draft>;
const localOrder = z.object({
  ...receipt,
  chainId: z.literal(31337),
  stage: z.enum([
    'sign',
    'approve',
    'fund',
    'funded',
    'protected',
    'unconfirmed',
    'settling',
    'released',
    'refunded',
  ]),
  partner: account,
  units: z.string().regex(/^[1-9]\d*$/),
  offerState: z.int().optional(),
  kind: z.string().optional(),
}) satisfies z.ZodType<LocalOrder>;
export const escrowOrder = z.object({
  ...receipt,
  chainId: z.union([z.literal(1), z.literal(23295)]),
  stage: z.enum([
    'sign',
    'signed',
    'quote',
    'mined',
    'funded',
    'confirming',
    'protected',
    'checking',
    'released',
    'refunded',
  ]),
  hash: digest.nullish(),
  item: text.nullish(),
  finalizedBlock: z.string().optional(),
  recheckAt: timestamp.optional(),
  buyerSuffix: z.string().optional(),
  sellerSuffix: z.string().optional(),
}) satisfies z.ZodType<EscrowOrder>;
export const reviewSchema = z.object({
  order: z.union([draft, localOrder, escrowOrder]),
  expires: timestamp,
  confirmed: command.optional(),
  consumed: z.boolean().optional(),
  checkout: z.unknown().optional(),
});
