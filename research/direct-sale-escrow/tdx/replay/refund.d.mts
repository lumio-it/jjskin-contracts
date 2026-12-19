import type { StreamProvider } from '@metamask/providers';
export function reviewRefund(
  provider: StreamProvider,
  digest: string,
  opening: unknown,
  packet: unknown,
): Promise<{
  from: string;
  to: string;
  chainId: '0x1';
  value: '0x0';
  gas: string;
  data: string;
  maxFeePerGas: string;
  maxPriorityFeePerGas: string;
}>;
