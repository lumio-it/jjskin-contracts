import { validUnits } from './usdc.ts';
import type { Room, Role } from './offer.ts';

export type Action = 'offer' | 'counter' | 'agree' | 'withdraw';
export type PriceMessage = Readonly<{
  wallet: `0x${string}`;
  role: Role;
  action: Action;
  units: string;
  previous: string;
  nonce: string;
  expiresAt: number;
}>;
export type SignedPrice = PriceMessage & { signature: string };
export type History = { room: Room; log: readonly SignedPrice[] };
export type Discussion = Readonly<{ room: Room; role: Role; tabId: number; until: number }>;

export function priceAction(log: readonly SignedPrice[], role: Role, selected: string | null) {
  const mine = log.find((entry) => entry.role === role);
  const theirs = log.find((entry) => entry.role !== role);
  if (!selected) return 'connect';
  if (mine && mine.wallet !== selected) return 'reconnect';
  if (theirs?.wallet === selected) return 'same-wallet';
  return 'sign';
}

export function canRequestCheckout(room: Room, latest?: SignedPrice): boolean {
  return latest?.action === 'agree' && room.items.length === 1 && validUnits(latest.units);
}
