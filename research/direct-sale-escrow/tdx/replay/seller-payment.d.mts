import type { StreamProvider } from '@metamask/providers';
import type { ReviewRecord } from '../../extension/infrastructure/discussion-api.ts';
type Payment =
  | { stage: 'waiting' }
  | { stage: 'funded' | 'released' | 'refunded'; hash: string; block: string; amount: string };
export type PublicReceipt =
  | { stage: 'waiting' }
  | (Exclude<Payment, { stage: 'waiting' }> & { buyer: string; seller: string });
export function readPaymentReceipt(
  provider: StreamProvider,
  orderId: string,
  deployment?: Parameters<typeof import('../../extension/domain/ethereum.ts').pinnedReceipt>[1],
  fundingHash?: string,
): Promise<PublicReceipt>;
export function sellerPayment(
  provider: StreamProvider,
  record: ReviewRecord,
  signature: string,
): Promise<Payment>;
