import type { StreamProvider } from '@metamask/providers';
import type { ReviewRecord } from '../../extension/infrastructure/discussion-api.ts';

export { CheckoutError, checkoutFees } from '../../extension/infrastructure/checkout-fees.ts';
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
