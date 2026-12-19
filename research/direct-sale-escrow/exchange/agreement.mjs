// Price signatures are never spend approvals. Their final digest commits to
// both wallets and the entire offer/counter/accept chain via previous.
import { getAddress, zeroAddress, zeroHash } from 'viem';
import { digest, display, exact, validUnits, normalized, seconds, verifyLog } from './protocol.mjs';

// This is a local selection, not evidence of consent. The seller must sign
// the actual escrow order and the buyer must submit fundAndBind. Never infer
// this mode from a wire object, a missing price log or a browser message.
const selections = new WeakSet();
export const isFixedOrder = (input) => selections.has(input);

export function fixedOrder(input) {
  const scheduled = Object.hasOwn(input, 'fundBy');
  exact(input, 'room buyer seller asset units nonce expiresAt' + (scheduled ? ' fundBy' : ''));
  const room = normalized(input.room);
  const { buyer, seller, asset, units, nonce, expiresAt } = input;
  if (
    !validUnits(units) ||
    room.items.length !== 1 ||
    ![buyer, seller].every(
      (wallet) =>
        typeof wallet === 'string' && getAddress(wallet) === wallet && wallet !== zeroAddress,
    ) ||
    buyer === seller ||
    typeof asset !== 'string' ||
    !/^[1-9]\d{0,19}$/.test(asset) ||
    BigInt(asset) >= 2n ** 64n ||
    typeof nonce !== 'string' ||
    !/^0x[0-9a-f]{64}$/.test(nonce) ||
    nonce === zeroHash ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= 0 ||
    (scheduled &&
      (!Number.isSafeInteger(input.fundBy) || input.fundBy <= 0 || input.fundBy > expiresAt))
  )
    throw Error('Invalid fixed order');
  Object.freeze(room.items);
  const terms = Object.freeze({
    room: Object.freeze(room),
    buyer,
    seller,
    asset,
    nonce,
    expiresAt,
    // Sign once through the Steam expiry unless the seller chose an earlier cutoff.
    fundBy: input.fundBy ?? expiresAt,
    units,
  });
  selections.add(terms);
  return terms;
}

export async function agreement(input, now = seconds()) {
  if (isFixedOrder(input)) {
    if (input.fundBy <= now) throw Error('Fixed order expired');
    return input;
  }
  const { room: raw, log } = input;
  const room = normalized(raw);
  await verifyLog(room, log, now);
  const last = log.at(-1);
  if (last?.action !== 'agree') throw Error('Both traders must agree.');
  const wallet = (role) => log.find((entry) => entry.role === role).wallet;
  return {
    room,
    buyer: wallet('buyer'),
    seller: wallet('seller'),
    units: last.units,
    nonce: digest(room, last),
    expiresAt: last.expiresAt,
  };
}

export async function matchAgreement(history, record, role, now = seconds()) {
  const { room, buyer, seller, units, nonce, expiresAt, asset } = await agreement(history, now);
  const { deal, mapping } = record.checkout;
  const view = record.order;
  const { order } = deal;
  if (
    view.chainId !== 1 ||
    view.role !== role ||
    view.id !== room.offer ||
    (asset !== undefined && (view.assets.length !== 1 || view.assets[0] !== asset)) ||
    view.digest !== deal.orderId ||
    view.buyer !== buyer ||
    view.seller !== seller ||
    order.buyer !== buyer ||
    order.seller !== seller ||
    order.nonce !== nonce ||
    mapping.buyerSteamId !== room.buyer ||
    mapping.sellerSteamId !== room.seller ||
    room.items.length !== 1 ||
    order.assetIds.length !== 1 ||
    order.amount !== units ||
    view.amount !== display(units) ||
    order.fundBy !== view.fundBy ||
    (isFixedOrder(history) && order.fundBy !== history.fundBy) ||
    order.fundBy > expiresAt ||
    order.fundBy <= now
  )
    throw Error('Checkout does not match this order.');
  return nonce;
}
