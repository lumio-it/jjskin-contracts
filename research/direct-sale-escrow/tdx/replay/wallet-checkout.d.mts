import type { StreamProvider } from '@metamask/providers';
import type { ReviewRecord } from '../../extension/infrastructure/discussion-api.ts';

export class CheckoutError extends Error {}
export type FundingStep = 'approve' | 'fund' | 'funded';
export function recoveryData(record: ReviewRecord): string | undefined;
export function verifyCheckout(record: ReviewRecord): Promise<void>;
export function verifySellerRequest(record: ReviewRecord): Promise<unknown>;
export function sellerQuote(
  provider: StreamProvider,
  record: ReviewRecord,
): {
  inspect(): Promise<'sign'>;
  sign(): Promise<string>;
};
export function walletCheckout(
  provider: StreamProvider,
  record: ReviewRecord,
): {
  inspect(): Promise<FundingStep>;
  submit(stage: 'approve' | 'fund', onHash: (hash: string) => Promise<void>): Promise<FundingStep>;
};

export function checkoutFees(
  client: import('viem').PublicClient,
  stage: 'approve' | 'fund' | 'settle',
  transaction: {
    account: import('viem').Address;
    to: import('viem').Address;
    data: import('viem').Hex;
  },
  cap: number,
): Promise<{
  gas: import('viem').Hex;
  maxFeePerGas: import('viem').Hex;
  maxPriorityFeePerGas: import('viem').Hex;
}>;
