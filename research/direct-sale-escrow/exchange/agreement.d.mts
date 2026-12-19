import type { History } from '../extension/domain/discussion.ts';
import type { Role, Room } from '../extension/domain/offer.ts';
import type { ReviewRecord } from '../extension/infrastructure/discussion-api.ts';

type Selection = Readonly<{
  room: Room;
  buyer: string;
  seller: string;
  asset: string;
  units: string;
  nonce: string;
  expiresAt: number;
  fundBy?: number;
}>;
declare const local: unique symbol;
export type FixedOrder = Selection & { readonly [local]: true };
export function fixedOrder(input: Selection): FixedOrder;
export function isFixedOrder(input: unknown): input is FixedOrder;

export function agreement(
  history: History | FixedOrder,
  now?: number,
): Promise<{
  room: Room;
  nonce: string;
  buyer: string;
  seller: string;
  units: string;
  expiresAt: number;
  asset?: string;
  fundBy?: number;
}>;
export function matchAgreement(
  history: History | FixedOrder,
  record: ReviewRecord,
  role: Role,
  now?: number,
): Promise<string>;
