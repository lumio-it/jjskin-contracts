import type { ItemCounts, Role } from './offer.ts';

export type LocalStage =
  | 'sign'
  | 'approve'
  | 'fund'
  | 'funded'
  | 'protected'
  | 'unconfirmed'
  | 'settling'
  | 'released'
  | 'refunded';
export type EscrowStage =
  | 'sign'
  | 'signed'
  | 'quote'
  | 'mined'
  | 'funded'
  | 'confirming'
  | 'protected'
  | 'checking'
  | 'released'
  | 'refunded';
type Terms = Readonly<{
  role: Role;
  amount: string;
  assets: readonly string[];
}>;
export type Draft = Terms & { chainId: 31337; stage: 'draft'; partner: string };
type Receipt = Terms &
  Readonly<{
    id: string;
    digest: string;
    closed: boolean;
    contract: string;
    token: string;
    buyer: string;
    seller: string;
    reference: string;
    matrix: readonly string[];
    fundBy?: number;
    protectionEnd?: number;
  }>;
export type LocalOrder = Receipt &
  Readonly<{
    chainId: 31337;
    stage: LocalStage;
    partner: string;
    units: string;
    offerState?: number;
    kind?: string;
  }>;
export type EscrowOrder = Receipt &
  Readonly<{
    chainId: 1 | 23295;
    stage: EscrowStage;
    hash?: string | null;
    item?: string | null;
    finalizedBlock?: string;
    sellerSuffix?: string;
    buyerSuffix?: string;
    recheckAt?: number;
  }>;
export type EscrowReview = EscrowOrder & Readonly<{ expires: number; checkout: boolean }>;
export type Review = Draft | LocalOrder | EscrowReview;
export type Confirmation =
  | { stage: 'checkout'; id: string; orderId: string }
  | {
      stage: 'sign' | 'approve' | 'fund';
      id: string;
      orderId: string;
      units: string;
      contract: string;
      token: string;
      chainId: 31337;
    };
export type Selection = Readonly<{
  draft?: boolean;
  partner?: string;
  id?: string;
  sent?: boolean;
  inactive?: boolean;
  items?: ItemCounts;
  assets?: readonly (string | undefined)[];
}>;

export function canReview(order: EscrowOrder): boolean {
  return (
    !order.hash &&
    !order.closed &&
    ((order.role === 'buyer' && order.stage === 'quote') ||
      (order.chainId === 1 && order.role === 'seller' && order.stage === 'sign'))
  );
}

export function matchesConfirmation(order: LocalOrder | EscrowOrder, command: Confirmation) {
  if (command.id !== order.id || command.orderId !== order.digest) return false;
  if (command.stage === 'checkout') return order.chainId !== 31337 && canReview(order);
  return (
    order.chainId === 31337 &&
    command.stage === order.stage &&
    command.chainId === order.chainId &&
    command.units === order.units &&
    command.contract === order.contract &&
    command.token === order.token
  );
}
