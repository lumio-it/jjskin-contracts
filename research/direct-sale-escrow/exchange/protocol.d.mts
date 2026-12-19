import type { Room, Role } from '../extension/domain/offer.ts';
import type { Action, PriceMessage, SignedPrice } from '../extension/domain/discussion.ts';
import type { TypedDataDefinition, Hex } from 'viem';

export const lifetime: number;
export function other(role: Role): Role;
export function validUnits(units: unknown): units is string;
export function amount(text: string): string;
export function display(units: string | bigint): string;
export function digest(room: Room, entry: PriceMessage): Hex;
export function actions(log: readonly SignedPrice[], role: Role): Action[];
export function checkNext(
  room: Room,
  log: readonly SignedPrice[],
  entry: PriceMessage,
  now?: number,
): TypedDataDefinition;
export function verifyLog(room: Room, log: readonly SignedPrice[], now?: number): Promise<void>;
