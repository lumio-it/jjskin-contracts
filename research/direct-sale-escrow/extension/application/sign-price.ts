import { checkNext, digest, verifyLog } from '../../exchange/protocol.mjs';
import type { History, PriceMessage, SignedPrice } from '../domain/discussion.ts';
import { ensureHistory } from './negotiate.ts';

interface PriceExchange {
  read(): Promise<readonly SignedPrice[]>;
  sign(typed: ReturnType<typeof checkNext>): Promise<string>;
  publish(signed: SignedPrice): Promise<SignedPrice[]>;
}

// A wallet dialog can stay open while the other trader changes the offer.
// Require the same verified history both before and after asking for a signature.
export async function signAndPublish(
  history: History,
  entry: PriceMessage,
  exchange: PriceExchange,
) {
  const { room, log } = history;
  const checkCurrent = async () => {
    const current = await exchange.read();
    ensureHistory(history, current);
    if (current.length !== log.length) throw Object.assign(Error(), { status: 409 });
  };
  await checkCurrent();
  const signature = await exchange.sign(checkNext(room, log, entry));
  const signed = { ...entry, signature };
  await verifyLog(room, [...log, signed]);
  await checkCurrent();
  const result = await exchange.publish(signed);
  await verifyLog(room, result);
  const published = result.at(-1);
  if (
    !published ||
    result.length !== log.length + 1 ||
    digest(room, published) !== digest(room, signed)
  )
    throw Error('Unconfirmed price update');
  return result;
}
