import type { EscrowOrder } from './receipt.ts';

export type PaymentStep = 'approve' | 'fund';
export type CheckoutStage = 'connect' | 'switch' | 'sign' | PaymentStep | 'funded';
export type Submission = { stage: PaymentStep; hash: string };

type ReviewIdentity = Pick<EscrowOrder, 'digest' | 'role' | 'stage' | 'chainId' | 'id'>;
type Review = { order: ReviewIdentity; expires: number; checkout?: unknown };

export function isCurrentReview(original: Review, fresh: Review | undefined, now: number): boolean {
  if (!fresh?.checkout || fresh.expires !== original.expires || fresh.expires <= now) return false;
  const { order } = original;
  return (
    order.digest === fresh.order.digest &&
    order.id === fresh.order.id &&
    order.chainId === fresh.order.chainId &&
    order.role === fresh.order.role &&
    order.stage === fresh.order.stage
  );
}

// An approval receipt can precede funding. Funding is terminal for this order.
export function maySubmit(step: PaymentStep, last?: Submission) {
  return !last || (step === 'fund' && last.stage === 'approve');
}
