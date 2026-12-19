import type { Address, Hex } from 'viem';
import type { Order } from '../permissionless/orders.ts';

export function orderMessage(
  escrow: Address,
  order: Order,
  chainId: 1 | 23295,
): {
  domain: { name: string; version: string; chainId: number; verifyingContract: Address };
  primaryType: 'Order';
  types: { Order: { name: string; type: string }[] };
  message: Order;
};
export function quoteMessages(
  input: { escrow: Address; order: Order; started: number; observed: number },
  chainId?: 1 | 23295,
): { orderId: Hex; statement: Hex };
