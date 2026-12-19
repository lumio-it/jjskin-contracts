// R7 only. Inputs come from the reviewed build and an independent read of the
// funded order. A registry listing is never an endorsement or a default.
import { encodeAbiParameters, isHex, keccak256, zeroHash, type Address, type Hex } from 'viem';

export type Manifest = Readonly<{ guestId: Hex; workload: Hex }>;
type Pin = Readonly<{ version: Hex; epoch: bigint }>;
type Order = Readonly<{
  seller: Address;
  buyer: Address;
  sellerSteamId: bigint;
  buyerSteamId: bigint;
  offerId: bigint;
  assetIds: readonly bigint[];
  amount: bigint;
  nonce: Hex;
  fundBy: bigint;
}>;

const domain = (verifyingContract: Address) =>
  ({ name: 'CS2 Steam Trade Escrow', version: '3', chainId: 1, verifyingContract }) as const;

function checkWord(word: Hex) {
  if (!isHex(word) || word.length !== 66 || word === zeroHash)
    throw Error('Invalid verifier input');
}

export function verifierVersion({ guestId, workload }: Manifest) {
  checkWord(guestId);
  checkWord(workload);
  return keccak256(
    encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }], [guestId, workload]),
  );
}

function matchExpectedVersion(chosen: Hex, manifest: Manifest) {
  const version = verifierVersion(manifest);
  if (chosen !== version) throw Error('Verifier does not match reviewed release');
  return version;
}

export function versionedQuote(escrow: Address, order: Order, selected: Hex, manifest: Manifest) {
  return {
    domain: domain(escrow),
    primaryType: 'Quote',
    types: {
      Quote: [
        { name: 'order', type: 'Order' },
        { name: 'version', type: 'bytes32' },
      ],
      Order: [
        { name: 'seller', type: 'address' },
        { name: 'buyer', type: 'address' },
        { name: 'sellerSteamId', type: 'uint64' },
        { name: 'buyerSteamId', type: 'uint64' },
        { name: 'offerId', type: 'uint64' },
        { name: 'assetIds', type: 'uint64[]' },
        { name: 'amount', type: 'uint96' },
        { name: 'nonce', type: 'bytes32' },
        { name: 'fundBy', type: 'uint64' },
      ],
    },
    message: {
      order: { ...order, assetIds: [...order.assetIds] },
      version: matchExpectedVersion(selected, manifest),
    },
  } as const;
}

export function migrationConsent(
  escrow: Address,
  orderId: Hex,
  current: Pin,
  target: Hex,
  manifest: Manifest,
  deadline: bigint,
) {
  const toVersion = matchExpectedVersion(target, manifest);
  checkWord(current.version);
  checkWord(orderId);
  const limit = 1n << 64n;
  if (current.epoch < 0n || current.epoch >= limit - 1n || deadline <= 0n || deadline >= limit)
    throw Error('Invalid epoch or deadline');
  if (current.version === toVersion) throw Error('No version change');
  return {
    domain: domain(escrow),
    primaryType: 'Migration',
    types: {
      Migration: [
        { name: 'orderId', type: 'bytes32' },
        { name: 'fromVersion', type: 'bytes32' },
        { name: 'toVersion', type: 'bytes32' },
        { name: 'epoch', type: 'uint64' },
        { name: 'deadline', type: 'uint64' },
      ],
    },
    message: { orderId, fromVersion: current.version, toVersion, epoch: current.epoch, deadline },
  } as const;
}
