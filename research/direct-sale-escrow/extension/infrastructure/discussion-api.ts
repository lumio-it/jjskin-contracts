import { z } from 'zod';
import { isAccount, type Room } from '../domain/offer.ts';
import type { History, SignedPrice } from '../domain/discussion.ts';
import { roomSchema, escrowOrder } from './schemas.ts';

const key = z.string().regex(/^[a-f0-9]{64}$/);
const sessionSchema = z.object({
  token: key,
  account: z.string().refine(isAccount),
  until: z.int().positive(),
});
export type Session = z.infer<typeof sessionSchema>;
const messageSchema = z.strictObject({
  role: z.enum(['buyer', 'seller']),
  wallet: z.templateLiteral(['0x', z.string()]).refine((value) => /^0x[a-f0-9]{40}$/i.test(value)),
  action: z.enum(['offer', 'counter', 'agree', 'withdraw']),
  units: z.string(),
  previous: z.string(),
  nonce: z.string(),
  expiresAt: z.int().positive(),
  signature: z.string(),
}) satisfies z.ZodType<SignedPrice>;
const historySchema = z.object({
  room: roomSchema,
  log: z.array(messageSchema).max(16),
}) satisfies z.ZodType<History>;
export const reviewRecord = z.object({
  order: escrowOrder,
  expires: z.int().positive(),
  checkout: z.record(z.string(), z.unknown()).optional(),
  history: historySchema.optional(),
});
export type ReviewRecord = z.infer<typeof reviewRecord>;
const log = z.object({ log: z.array(messageSchema).max(16), checkout: z.boolean().optional() });
const responses = {
  availability: z.object({ extensionId: z.string(), protocol: z.string() }),
  session: sessionSchema,
  inbox: z.object({
    rooms: z.array(z.object({ room: key, deadline: z.int().positive() })).max(128),
  }),
  read: log,
  publish: log,
  checkout: z.discriminatedUnion('state', [
    z.object({ state: z.literal('review'), record: reviewRecord }),
    z.object({ state: z.literal('waiting') }),
    z.object({ state: z.literal('signed') }),
  ]),
};
type Endpoint = keyof typeof responses;
type Payloads = {
  availability: Record<string, never>;
  session: { ticket: string; verifier: string };
  inbox: Record<string, never>;
  read: { key: string };
  publish: { room: Room; entry: SignedPrice };
  checkout: { room: Room; nonce: string; signed: Signature | null };
};
export type Signature = { digest: string; signature: string };

// Fixed server. Steam pages cannot supply a target URL, a signature or a chain ID.
export const service = 'https://jjskin.com/api/p2p/v1';
export const epoch = () => Math.floor(Date.now() / 1000);
export const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (n) => n.toString(16).padStart(2, '0')).join('');
export const random = () => hex(crypto.getRandomValues(new Uint8Array(32)));
export const hash = async (text: string) =>
  hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))));
export const keyFor = (room: Room) =>
  hash(
    JSON.stringify({
      offer: room.offer,
      buyer: room.buyer,
      seller: room.seller,
      items: [...room.items].sort(),
    }),
  );
export function request<K extends Endpoint>(
  path: K,
  data: Payloads[K],
  token?: string,
): Promise<z.output<(typeof responses)[K]>>;
export async function request(path: Endpoint, data: Payloads[Endpoint], token?: string) {
  const response = await fetch(service + '/' + path, {
    method: 'POST',
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    cache: 'no-store',
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: 'Bearer ' + token } : {}),
    },
    body: JSON.stringify(data),
    signal: AbortSignal.timeout(12000),
  });
  if (!response.ok || !response.headers.get('content-type')?.startsWith('application/json'))
    throw Object.assign(Error('Price service unavailable'), { status: response.status });
  return responses[path].parse(await response.json());
}

export async function current() {
  const result = sessionSchema.safeParse((await chrome.storage.session.get('p2p')).p2p);
  return result.success && result.data.until > epoch() ? result.data : null;
}
export async function checkAvailability() {
  const supported = await request('availability', {}).catch(() => null);
  if (supported?.extensionId !== chrome.runtime.id || supported?.protocol !== 'PriceMessage/1')
    throw Error('Price service unavailable');
}
export async function signIn(expected: string) {
  await checkAvailability();
  const verifier = random();
  const redirect = chrome.identity.getRedirectURL('p2p');
  const url = service + '/login?challenge=' + (await hash(verifier));
  const result = await chrome.identity.launchWebAuthFlow({ url, interactive: true });
  if (!result?.startsWith(redirect + '#') || !/^#[a-f0-9]{64}$/.test(result.slice(redirect.length)))
    throw Error('Sign-in failed');
  const session = await request('session', { ticket: result.slice(redirect.length + 1), verifier });
  if (
    session.account !== expected ||
    !/^[a-f0-9]{64}$/.test(session.token) ||
    !Number.isSafeInteger(session.until) ||
    session.until <= epoch() ||
    session.until > epoch() + 3660
  )
    throw Error('Account mismatch');
  await chrome.storage.session.set({ p2p: session });
  return session;
}
