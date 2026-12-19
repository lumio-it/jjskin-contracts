import {
  canReview,
  matchesConfirmation,
  type Review,
  type Draft,
  type LocalOrder,
  type EscrowOrder,
  type Confirmation,
} from '../domain/receipt.ts';
import { matchesDeployment, matchesPinnedOrder, validEthereumStage } from '../domain/ethereum.ts';

type StoredReview = {
  order: Draft | LocalOrder | EscrowOrder;
  expires: number;
  confirmed?: Confirmation;
  checkout?: unknown;
};
type Decision =
  | { kind: 'display'; review: Review }
  | { kind: 'open'; digest: string }
  | { kind: 'confirm'; command: Confirmation };

export function decideReview(
  record: StoredReview,
  now: number,
  command?: Confirmation,
): Decision | null {
  if (record.expires <= now) return null;
  const { order } = record;
  if (order.chainId === 31337) {
    if (!command) return { kind: 'display', review: order };
    if (order.stage === 'draft' || record.confirmed || !matchesConfirmation(order, command))
      return null;
    return { kind: 'confirm', command };
  }
  if (order.chainId !== 23295) {
    const pinned =
      order.stage === 'funded' && !record.checkout
        ? matchesPinnedOrder(order)
        : matchesDeployment(order);
    if (!pinned || !validEthereumStage(order)) return null;
  }
  const checkout = Boolean(record.checkout && canReview(order));
  if (!command) return { kind: 'display', review: { ...order, expires: record.expires, checkout } };
  return checkout && matchesConfirmation(order, command)
    ? { kind: 'open', digest: order.digest }
    : null;
}
