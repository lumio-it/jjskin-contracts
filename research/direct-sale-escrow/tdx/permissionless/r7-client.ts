// R7 only. No signer, storage, endpoint discovery, or transaction submission.
// The caller supplies local build pins and the trader's independent order ID.
import {
  type Address,
  type Hex,
  type PublicClient,
  concatHex,
  encodeFunctionData,
  encodePacked,
  fromRlp,
  hexToBytes,
  isAddressEqual,
  keccak256,
  numberToHex,
  parseAbi,
  recoverAddress,
  sha256,
  zeroAddress,
} from 'viem';
import { settlementCall } from './client.ts';
import { circleUSDC } from '../../extension/domain/ethereum.ts';
import {
  type Manifest,
  migrationConsent,
  verifierVersion,
} from '../../extension/infrastructure/verifier-policy.ts';
import {
  type Deployment,
  type Opening,
  READ_WINDOW_SECONDS,
  actionSchema,
  expectedOrderId,
  nonzeroWord,
  pendingOffer,
  restoreOpening,
  signatureSchema,
  timestamp,
} from './orders.ts';

type Chain = Pick<PublicClient, 'getChainId' | 'getBlock' | 'getCode' | 'readContract' | 'call'>;
export type Release = Deployment & Manifest;
type Funded = Readonly<{ orderId: Hex; opening: Opening }>;
export type Terms = Pick<Opening, 'intent' | 'assetIds' | 'buyerSteamId' | 'sellerSteamId'>;
type Request = Funded | Readonly<{ orderId: Hex; terms: Terms }>;
type Source = Readonly<{ signer: Address; header: Hex }>;
const REGISTRATION_WINDOW_SECONDS = 30 * 60;
const BLOCKHASH_HISTORY = 256n;
const BOUND = 1; // R7Messages.State.Bound
const abi = parseAbi([
  'struct Order { address seller; address buyer; uint64 sellerSteamId; uint64 buyerSteamId; uint64 offerId; uint64[] assetIds; uint96 amount; bytes32 nonce; uint64 fundBy; }',
  'function fundAndBind(Order,bytes32,bytes,uint64,uint64,bytes) returns (bytes32)',
  'function register(bytes32,address,bytes32,bytes,bytes)',
  'function paymentToken() view returns (address)',
  'function steamVerifier() view returns (address)',
  'function versions(bytes32) view returns (bytes32,bytes32)',
  'function active(bytes32,address) view returns (bool)',
  'function observers(bytes32,address) view returns (bytes32,uint64,uint64)',
  'function verify(bytes32,uint64,bytes32,uint64,bytes) view returns (bool)',
  'function escrows(bytes32) view returns (address,uint96,address,uint8,uint64,uint64)',
  'function policies(bytes32) view returns (bytes32,uint64,uint64)',
]);

async function checkedHead(chain: Chain) {
  if ((await chain.getChainId()) !== 1) throw Error('Wrong chain');
  return chain.getBlock({ blockTag: 'latest' });
}
type Head = Pick<Awaited<ReturnType<typeof checkedHead>>, 'number' | 'timestamp'>;

async function canonicalAnchor(chain: Chain, header: Hex, head: Head, maxAge: number) {
  if (header.length > 4098) throw Error('Oversized anchor');
  const fields = fromRlp(header);
  if (
    !Array.isArray(fields) ||
    fields.length < 15 ||
    typeof fields[8] !== 'string' ||
    typeof fields[11] !== 'string'
  )
    throw Error('Invalid anchor');
  const number = BigInt(fields[8]);
  const time = BigInt(fields[11]);
  const hash = keccak256(header);
  const block = await chain.getBlock({ blockNumber: number });
  if (
    block.hash !== hash ||
    block.timestamp !== time ||
    number >= head.number ||
    head.number - number > BLOCKHASH_HISTORY ||
    time <= 0n ||
    time > head.timestamp ||
    head.timestamp - time > BigInt(maxAge)
  )
    throw Error('Stale or noncanonical anchor');
  return { hash, time };
}

// Pin all reads to one block. Publication alone says nothing about the program.
export async function checkedDeployment(chain: Chain, release: Release, head: Head) {
  const { escrow, registry } = release;
  const version = verifierVersion(release);
  const at = { blockNumber: head.number };
  const read = { ...at, abi, address: registry };
  const [saleCode, registryCode, token, verifier, [guest, workload]] = await Promise.all([
    chain.getCode({ ...at, address: escrow }),
    chain.getCode({ ...at, address: registry }),
    chain.readContract({ ...read, address: escrow, functionName: 'paymentToken' }),
    chain.readContract({ ...read, address: escrow, functionName: 'steamVerifier' }),
    chain.readContract({ ...read, functionName: 'versions', args: [version] }),
  ]);
  if (
    !saleCode ||
    saleCode === '0x' ||
    keccak256(saleCode) !== release.escrowCodeHash ||
    !registryCode ||
    registryCode === '0x' ||
    keccak256(registryCode) !== release.registryCodeHash ||
    !isAddressEqual(token, circleUSDC) ||
    !isAddressEqual(verifier, registry) ||
    guest !== release.guestId ||
    workload !== release.workload
  )
    throw Error('R7 deployment mismatch');
  return version;
}

async function checkedNode(
  chain: Chain,
  release: Release,
  signer: Address,
  head: Head,
  started: bigint,
) {
  const version = await checkedDeployment(chain, release, head);
  const read = {
    abi,
    address: release.registry,
    blockNumber: head.number,
    args: [version, signer] as const,
  };
  const [active, [cert, enrolled, expires]] = await Promise.all([
    chain.readContract({ ...read, functionName: 'active' }),
    chain.readContract({ ...read, functionName: 'observers' }),
  ]);
  if (
    signer === zeroAddress ||
    !active ||
    enrolled === 0n ||
    enrolled > started ||
    expires <= head.timestamp ||
    !nonzeroWord.safeParse(cert).success
  )
    throw Error('Inactive R7 observer');
  return { version, certificateSha256: cert };
}

// The registry checks the Groth16 seal in simulation. This does not establish
// a reviewed workload or replace the caller's own verification of the image.
type Registration = Source & Readonly<{ cert: Hex; journal: Hex; seal: Hex }>;
export async function r7RegistrationCall(
  chain: Chain,
  release: Release,
  { signer, header, cert, journal, seal }: Registration,
) {
  const head = await checkedHead(chain);
  const version = await checkedDeployment(chain, release, head);
  const { hash, time } = await canonicalAnchor(chain, header, head, REGISTRATION_WINDOW_SECONDS);
  const to = release.registry;
  nonzeroWord.parse(cert);
  const identity = sha256(
    encodePacked(
      ['string', 'uint256', 'address', 'address', 'bytes32'],
      ['JJSKIN/TDX/register/v1', 1n, to, signer, cert],
    ),
  );
  const expected = concatHex([release.workload, identity, hash, numberToHex(time, { size: 8 })]);
  if (signer === zeroAddress || journal !== expected || !/^0xe71e6620[\da-f]{512}$/.test(seal))
    throw Error('Registration mismatch');
  const data = encodeFunctionData({
    abi,
    functionName: 'register',
    args: [version, signer, cert, header, seal],
  });
  await chain.call({ to, data });
  return { to, data };
}

async function fundedPolicy(
  chain: Chain,
  release: Release,
  { opening, orderId }: Funded,
  blockNumber: bigint,
) {
  const { order } = restoreOpening(opening, release, orderId);
  const read = { abi, address: release.escrow, blockNumber, args: [orderId] as const };
  const [[seller, amount, buyer, state, boundAt, offer], [version, epoch, changedAt]] =
    await Promise.all([
      chain.readContract({ ...read, functionName: 'escrows' }),
      chain.readContract({ ...read, functionName: 'policies' }),
    ]);
  if (
    state !== BOUND ||
    !isAddressEqual(seller, order.seller) ||
    !isAddressEqual(buyer, order.buyer) ||
    amount !== order.amount ||
    offer !== order.offerId ||
    boundAt === 0n
  )
    throw Error('Order is not funded');
  return { version, epoch, changedAt, boundAt };
}

// Require a registered target before proposing migration. No guarantee of uptime.
export async function reviewMigration(
  chain: Chain,
  target: Release,
  signer: Address,
  order: Funded,
  deadline: bigint,
) {
  const head = await checkedHead(chain);
  if (deadline <= head.timestamp) throw Error('Expired migration deadline');
  const [node, current] = await Promise.all([
    checkedNode(chain, target, signer, head, head.timestamp),
    fundedPolicy(chain, target, order, head.number),
  ]);
  return migrationConsent(target.escrow, order.orderId, current, node.version, target, deadline);
}

async function checkedAction(
  chain: Chain,
  release: Release,
  request: Request,
  head: Head,
  started: bigint,
) {
  if ('opening' in request) {
    const { version, epoch, changedAt, boundAt } = await fundedPolicy(
      chain,
      release,
      request,
      head.number,
    );
    if (version !== verifierVersion(release) || started <= changedAt || started < boundAt)
      throw Error('Order policy mismatch');
    if (!Number.isSafeInteger(Number(epoch))) throw Error('Epoch outside JSON range');
    return { action: actionSchema.parse({ settle: request.opening }), epoch };
  }
  if (expectedOrderId(request.terms, release) !== request.orderId) throw Error('Order mismatch');
  const { intent } = request.terms;
  if (BigInt(intent.deadline) <= head.timestamp) throw Error('Expired funding deadline');
  return { action: actionSchema.parse({ pending: intent }), epoch: 0n };
}

export async function selectR7Observer(
  chain: Chain,
  release: Release,
  { signer, header }: Source,
  request: Request,
) {
  const head = await checkedHead(chain);
  const { hash, time } = await canonicalAnchor(chain, header, head, READ_WINDOW_SECONDS);
  const [{ version, certificateSha256 }, { epoch, action }] = await Promise.all([
    checkedNode(chain, release, signer, head, time),
    checkedAction(chain, release, request, head, time),
  ]);
  const registry = release.registry;
  const orderId = request.orderId;
  const anchor = {
    hash: Array.from(hexToBytes(hash)),
    timestamp: timestamp.parse(Number(time)),
    policy: { version: Array.from(hexToBytes(version)), epoch: Number(epoch) },
  };
  async function proof(statement: Hex, signature: Hex) {
    signatureSchema.parse(signature);
    const digest = keccak256(
      encodePacked(
        ['string', 'bytes32', 'uint64', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32'],
        ['JJSKIN/TDX/observe/r7', version, epoch, 1n, registry, hash, time, statement],
      ),
    );
    if (!isAddressEqual(await recoverAddress({ hash: digest, signature }), signer))
      throw Error('Wrong observer or policy');
    const latest = await checkedHead(chain);
    if ('settle' in action) {
      const current = await fundedPolicy(
        chain,
        release,
        { orderId, opening: action.settle },
        latest.number,
      );
      if (current.version !== version || current.epoch !== epoch)
        throw Error('Order policy changed');
    }
    const bytes = concatHex([signature, header]);
    const accepted = await chain.readContract({
      abi,
      address: registry,
      blockNumber: latest.number,
      functionName: 'verify',
      args: [version, epoch, statement, time, bytes],
    });
    if (!accepted) throw Error('Registry rejected evidence');
    return bytes;
  }
  return { action, anchor, version, orderId, certificateSha256, proof };
}

type Observer = Pick<Awaited<ReturnType<typeof selectR7Observer>>, 'proof' | 'version' | 'orderId'>;

function checkObserver(release: Release, orderId: Hex, observer: Observer) {
  if (observer.orderId !== orderId) throw Error('Order mismatch');
  if (observer.version !== verifierVersion(release)) throw Error('Observer policy mismatch');
}

// The wire format of terminal evidence is unchanged. Only R7 checks the
// current version and epoch before using the shared settlement encoder.
export async function r7SettlementCall(
  chain: Chain,
  release: Release,
  { opening, orderId }: Funded,
  receipt: unknown,
  observer: Observer,
) {
  checkObserver(release, orderId, observer);
  return settlementCall(chain, release, opening, orderId, receipt, observer);
}

export async function r7FundingCall(
  chain: Chain,
  release: Release,
  orderId: Hex,
  receipt: unknown,
  sellerSignature: Hex,
  observer: Observer,
) {
  checkObserver(release, orderId, observer);
  const version = observer.version;
  const { order, opening, signature, statement } = pendingOffer(receipt, release, orderId);
  const proof = await observer.proof(statement, signature);
  const data = encodeFunctionData({
    abi,
    functionName: 'fundAndBind',
    args: [
      order,
      version,
      sellerSignature,
      BigInt(opening.started),
      BigInt(opening.observed),
      proof,
    ],
  });
  const to = release.escrow;
  await chain.call({ to, data, account: order.buyer });
  return { to, data };
}
