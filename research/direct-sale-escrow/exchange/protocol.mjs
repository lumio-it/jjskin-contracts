// Indicative prices only. This domain and these fields cannot produce an escrow Order.
import {
  getAddress,
  hashTypedData,
  verifyTypedData,
  sha256,
  toHex,
  zeroAddress,
  zeroHash,
} from 'viem';

import { display, validUnits } from '../extension/domain/usdc.ts';
export { display, validUnits };
export const lifetime = 1800;
export const other = (role) => (role === 'buyer' ? 'seller' : 'buyer');
export const seconds = () => Math.floor(Date.now() / 1000);

function requireValid(condition) {
  if (!condition) throw Error('Invalid negotiation');
}
export function exact(object, fields) {
  requireValid(
    object &&
      typeof object === 'object' &&
      !Array.isArray(object) &&
      Object.keys(object).sort().join(' ') === fields.split(' ').sort().join(' ') &&
      fields.split(' ').every((key) => Object.hasOwn(object, key)),
  );
}
function identifier(value) {
  requireValid(
    typeof value === 'string' && /^[1-9]\d{0,19}$/.test(value) && BigInt(value) < 2n ** 64n,
  );
  return value;
}
export function steamId(value) {
  const n = BigInt(identifier(value)) - 76561197960265728n;
  requireValid(n > 0n && n < 2n ** 32n);
  return value;
}
export function normalized(input) {
  exact(input, 'offer buyer seller items');
  const { offer, buyer, seller, items } = input;
  requireValid(
    steamId(buyer) !== steamId(seller) &&
      Array.isArray(items) &&
      items.length &&
      items.length <= 64,
  );
  for (const item of items) {
    requireValid(typeof item === 'string');
    const match = /^classinfo\/730\/([1-9]\d{0,19})\/(0|[1-9]\d{0,19})$/.exec(item);
    requireValid(match && identifier(match[1]) && BigInt(match[2]) < 2n ** 64n);
  }
  return { offer: identifier(offer), buyer, seller, items: [...items].sort() };
}
export const roomId = (room) => sha256(toHex(JSON.stringify(normalized(room)))).slice(2);
export function amount(text) {
  requireValid(
    typeof text === 'string' && text.length <= 30 && /^(0|[1-9]\d*)(\.\d{1,6})?$/.test(text),
  );
  const [a, b = ''] = text.split('.');
  const value = BigInt(a + b.padEnd(6, '0'));
  requireValid(value > 0n && value < 2n ** 96n);
  return String(value);
}
const fields = [
  ['purpose', 'string'],
  ['offer', 'uint64'],
  ['buyerSteamId', 'uint64'],
  ['sellerSteamId', 'uint64'],
  ['classes', 'string[]'],
  ['role', 'string'],
  ['wallet', 'address'],
  ['action', 'string'],
  ['priceUSDC', 'string'],
  ['previous', 'bytes32'],
  ['nonce', 'bytes32'],
  ['expiresAt', 'uint64'],
].map(([name, type]) => ({ name, type }));
export function priceMessage(input, entry) {
  const room = normalized(input);
  const { role, wallet, action, units, previous, nonce, expiresAt } = entry;
  requireValid(
    ['buyer', 'seller'].includes(role) &&
      ['offer', 'counter', 'agree', 'withdraw'].includes(action),
  );
  requireValid(
    typeof wallet === 'string' && getAddress(wallet) === wallet && wallet !== zeroAddress,
  );
  requireValid(validUnits(units));
  requireValid(
    [previous, nonce].every((v) => typeof v === 'string' && /^0x[a-f0-9]{64}$/.test(v)) &&
      nonce !== zeroHash &&
      Number.isSafeInteger(expiresAt) &&
      expiresAt > 0,
  );
  return {
    domain: { name: 'JJSKIN Price Discussion', version: '1', chainId: 1 },
    primaryType: 'PriceMessage',
    types: { PriceMessage: fields },
    message: {
      purpose: 'Price only. No payment or item transfer.',
      offer: room.offer,
      buyerSteamId: room.buyer,
      sellerSteamId: room.seller,
      classes: room.items,
      role,
      wallet,
      action,
      priceUSDC: display(units),
      previous,
      nonce,
      expiresAt,
    },
  };
}
export const digest = (room, entry) => hashTypedData(priceMessage(room, entry));
export function actions(log, role) {
  const last = log.at(-1);
  if (!last) return ['offer'];
  if (last.action === 'agree' || last.action === 'withdraw') return [];
  if (last.role === role) return ['withdraw'];
  return log.length >= 15 ? ['agree'] : ['agree', 'counter'];
}

export function checkNext(room, log, entry, now = seconds()) {
  const typed = priceMessage(room, entry);
  const last = log.at(-1);
  const own = log.find((m) => m.role === entry.role);
  requireValid(log.length < 16 && actions(log, entry.role).includes(entry.action));
  requireValid(entry.previous === (last ? digest(room, last) : zeroHash));
  requireValid(
    entry.expiresAt > now &&
      entry.expiresAt <= now + lifetime &&
      (!last || last.expiresAt === entry.expiresAt),
  );
  requireValid(!own || own.wallet === entry.wallet);
  requireValid(!last || last.role === entry.role || last.wallet !== entry.wallet);
  if (entry.action === 'counter') requireValid(last.units !== entry.units);
  if (entry.action === 'agree' || entry.action === 'withdraw')
    requireValid(last.units === entry.units);
  requireValid(!log.some((m) => m.nonce === entry.nonce));
  return typed;
}
export async function verifyNext(room, log, entry, now = seconds()) {
  exact(entry, 'role wallet action units previous nonce expiresAt signature');
  const typed = checkNext(room, log, entry, now);
  requireValid(typeof entry.signature === 'string' && /^0x[0-9a-f]{130}$/i.test(entry.signature));
  requireValid(
    await verifyTypedData({ ...typed, address: entry.wallet, signature: entry.signature }),
  );
}
export async function verifyLog(room, log, now = seconds()) {
  requireValid(Array.isArray(log) && log.length <= 16);
  for (let i = 0; i < log.length; i++) await verifyNext(room, log.slice(0, i), log[i], now);
}
