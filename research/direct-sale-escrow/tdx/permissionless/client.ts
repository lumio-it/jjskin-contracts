// Read-only client. Deployment pins and expected terms must come from the
// reviewed build and the trader's own Steam view, never the observer response.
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
import {
  type Deployment,
  type Order,
  READ_WINDOW_SECONDS,
  pendingOffer,
  restoreOpening,
  signatureSchema,
  terminalEvidence,
  timestamp,
  nonzeroWord,
} from './orders.ts';

export { actionSchema, restoreOpening, type Deployment, type Opening } from './orders.ts';

export const guest = '0x32a7fcaadea43adb32e986ae541e345b120e4fad54bbeac959a460b9eda54148';
const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const abi = parseAbi([
  'struct Order { address seller; address buyer; uint64 sellerSteamId; uint64 buyerSteamId; uint64 offerId; uint64[] assetIds; uint96 amount; bytes32 nonce; uint64 fundBy; }',
  'function fundAndBind(Order order,bytes sellerSignature,uint64 requestStartedAt,uint64 observedAt,bytes proof)',
  'function paymentToken() view returns (address)',
  'function steamVerifier() view returns (address)',
  'function GUEST_ID() view returns (bytes32)',
  'function WORKLOAD() view returns (bytes32)',
  'function active(address) view returns (bool)',
  'function observers(address) view returns (bytes32,uint64,uint64,bool)',
  'function verify(bytes32,bytes) view returns (bool)',
  'function register(address,bytes32,bytes,bytes)',
  'struct SteamEvidence { uint64 offerId; uint64 tradeId; uint64 tradeStartedAt; uint64 requestStartedAt; uint64 observedAt; uint64 protectionEndsAt; uint8 outcome; }',
  'function escrows(bytes32) view returns (address,uint96,address,uint8,uint64,uint64)',
  'function hashEvidence(bytes32,SteamEvidence) view returns (bytes32)',
  'function settle(bytes32,SteamEvidence,bytes)',
]);

type Chain = Pick<PublicClient, 'getChainId' | 'getBlock' | 'getCode' | 'readContract' | 'call'>;

function parseHeader(header: Hex) {
  if (header.length > 4098) throw Error('Oversized header');
  const fields = fromRlp(header);
  if (
    !Array.isArray(fields) ||
    fields.length < 15 ||
    typeof fields[8] !== 'string' ||
    typeof fields[11] !== 'string'
  )
    throw Error('Invalid header');
  return {
    header,
    hash: keccak256(header),
    number: BigInt(fields[8]),
    timestamp: BigInt(fields[11]),
  };
}

type Anchor = ReturnType<typeof parseHeader>;

async function canonicalHead(chain: Chain, anchor: Anchor) {
  const [block, latest] = await Promise.all([
    chain.getBlock({ blockNumber: anchor.number }),
    chain.getBlock({ blockTag: 'latest' }),
  ]);
  if (
    block.hash !== anchor.hash ||
    block.timestamp !== anchor.timestamp ||
    latest.number < anchor.number ||
    latest.timestamp < anchor.timestamp ||
    latest.timestamp - anchor.timestamp > BigInt(READ_WINDOW_SECONDS)
  )
    throw Error('Stale or noncanonical observation block');
  return latest;
}

function matchesCode(code: Hex | undefined, expected: Hex) {
  return !!code && code !== '0x' && keccak256(code) === expected;
}

async function checkDeployment(chain: Chain, deployment: Deployment, blockNumber: bigint) {
  const { escrow, registry } = deployment;
  const at = { blockNumber };
  const read = { ...at, abi, address: registry };
  const [escrowCode, registryCode, verifier, token, image, measurement] = await Promise.all([
    chain.getCode({ ...at, address: escrow }),
    chain.getCode({ ...at, address: registry }),
    chain.readContract({ ...read, address: escrow, functionName: 'steamVerifier' }),
    chain.readContract({ ...read, address: escrow, functionName: 'paymentToken' }),
    chain.readContract({ ...read, functionName: 'GUEST_ID' }),
    chain.readContract({ ...read, functionName: 'WORKLOAD' }),
  ]);
  if (
    !matchesCode(escrowCode, deployment.escrowCodeHash) ||
    !matchesCode(registryCode, deployment.registryCodeHash) ||
    !isAddressEqual(deployment.registry, verifier) ||
    !isAddressEqual(token, usdc) ||
    image !== guest ||
    measurement !== nonzeroWord.parse(deployment.workload)
  )
    throw Error('Unqualified observer');
}

async function checkedCertificate(
  chain: Chain,
  registry: Address,
  signer: Address,
  anchor: Anchor,
  latest: { number: bigint; timestamp: bigint },
) {
  const read = { abi, address: registry, blockNumber: latest.number, args: [signer] as const };
  const [active, entry] = await Promise.all([
    chain.readContract({ ...read, functionName: 'active' }),
    chain.readContract({ ...read, functionName: 'observers' }),
  ]);
  const [cert, enrolled, expires, retired] = entry;
  if (
    !active ||
    retired ||
    enrolled === 0n ||
    enrolled > anchor.timestamp ||
    expires <= latest.timestamp ||
    !nonzeroWord.safeParse(cert).success
  )
    throw Error('Unqualified observer');
  return { certificateSha256: cert, expiresAt: timestamp.parse(Number(expires)) };
}

function observationProof(chain: Chain, registry: Address, signer: Address, anchor: Anchor) {
  return async (statement: Hex, signature: Hex) => {
    if (!signatureSchema.safeParse(signature).success) throw Error('Invalid signature');
    const hash = keccak256(
      encodePacked(
        ['string', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32'],
        ['JJSKIN/TDX/observe/v1', 1n, registry, anchor.hash, anchor.timestamp, statement],
      ),
    );
    if (!isAddressEqual(await recoverAddress({ hash, signature }), signer))
      throw Error('Wrong observer');
    const proof = concatHex([signature, anchor.header]);
    // Recheck at use, including retirement and key/anchor expiry after a long read.
    const accepted = await chain.readContract({
      abi,
      address: registry,
      functionName: 'verify',
      args: [statement, proof],
    });
    if (!accepted) throw Error('Registry rejected evidence');
    return proof;
  };
}

// The same hash and time go to the observer before any TLSN transcript is started.
export async function selectObserver(
  chain: Chain,
  deployment: Deployment,
  signer: Address,
  header: Hex,
) {
  const { escrow, registry } = deployment;
  if ((await chain.getChainId()) !== 1) throw Error('Wrong chain');
  const anchor = parseHeader(header);
  if (
    signer === zeroAddress ||
    escrow === zeroAddress ||
    registry === zeroAddress ||
    isAddressEqual(escrow, registry)
  )
    throw Error('Invalid deployment');
  const latest = await canonicalHead(chain, anchor);
  const [, certificate] = await Promise.all([
    checkDeployment(chain, deployment, latest.number),
    checkedCertificate(chain, registry, signer, anchor, latest),
  ]);
  return {
    signer,
    ...certificate,
    anchor: {
      hash: Array.from(hexToBytes(anchor.hash)),
      timestamp: timestamp.parse(Number(anchor.timestamp)),
    },
    proof: observationProof(chain, registry, signer, anchor),
  };
}

// For a separately verified production receipt. No wallet or transaction sender.
export function registrationCall(
  deployment: Deployment,
  signer: Address,
  cert: Hex,
  header: Hex,
  journal: Hex,
  seal: Hex,
) {
  const anchor = parseHeader(header);
  const identity = sha256(
    encodePacked(
      ['string', 'uint256', 'address', 'address', 'bytes32'],
      ['JJSKIN/TDX/register/v1', 1n, deployment.registry, signer, cert],
    ),
  );
  const expected = concatHex([
    deployment.workload,
    identity,
    anchor.hash,
    numberToHex(anchor.timestamp, { size: 8 }),
  ]);
  if (
    !/^0xe71e6620[\da-f]{512}$/.test(seal) ||
    journal !== expected ||
    signer === zeroAddress ||
    !nonzeroWord.safeParse(cert).success ||
    !nonzeroWord.safeParse(deployment.workload).success
  )
    throw Error('Registration mismatch');
  return {
    to: deployment.registry,
    data: encodeFunctionData({ abi, functionName: 'register', args: [signer, cert, header, seal] }),
  };
}

type Observer = Pick<Awaited<ReturnType<typeof selectObserver>>, 'proof'>;

async function simulate(chain: Chain, to: Address, data: Hex, account?: Address) {
  if ((await chain.getChainId()) !== 1) throw Error('Wrong chain');
  await chain.call({ to, data, account });
  return { to, data };
}

// The buyer has already reviewed the commitment and approved the exact amount.
// Rebuild locally, discarding all public aliases supplied by the endpoint.
export async function fundingCall(
  chain: Chain,
  deployment: Deployment,
  expectedId: Hex,
  pending: unknown,
  sellerSignature: Hex,
  observer: Observer,
) {
  const { opening, order, statement, signature } = pendingOffer(pending, deployment, expectedId);
  const proof = await observer.proof(statement, signature);
  const data = encodeFunctionData({
    abi,
    functionName: 'fundAndBind',
    args: [order, sellerSignature, BigInt(opening.started), BigInt(opening.observed), proof],
  });
  return simulate(chain, deployment.escrow, data, order.buyer);
}

const BOUND = 1; // SteamTradeEscrow.State.Bound

async function checkFundedOrder(
  chain: Chain,
  escrow: Address,
  fundedId: Hex,
  order: Order,
  requestStartedAt: bigint,
) {
  const [seller, amount, buyer, state, boundAt, offerId] = await chain.readContract({
    abi,
    address: escrow,
    functionName: 'escrows',
    args: [fundedId],
  });
  if (
    state !== BOUND ||
    !isAddressEqual(seller, order.seller) ||
    !isAddressEqual(buyer, order.buyer) ||
    offerId !== order.offerId ||
    amount !== order.amount ||
    boundAt === 0n ||
    boundAt > requestStartedAt
  )
    throw Error('Order is not funded');
}

// Recompute from the original order and ask the pinned escrow for the typed hash.
// The submitter gets calldata only. Simulate it just before wallet submission.
export async function settlementCall(
  chain: Chain,
  deployment: Deployment,
  opening: unknown,
  fundedId: Hex,
  receipt: unknown,
  observer: Observer,
) {
  const { order } = restoreOpening(opening, deployment, fundedId);
  const { evidence, signature } = terminalEvidence(receipt, fundedId, order.offerId);
  await checkFundedOrder(chain, deployment.escrow, fundedId, order, evidence.requestStartedAt);
  const digest = await chain.readContract({
    abi,
    address: deployment.escrow,
    functionName: 'hashEvidence',
    args: [fundedId, evidence],
  });
  const proof = await observer.proof(digest, signature);
  const data = encodeFunctionData({
    abi,
    functionName: 'settle',
    args: [fundedId, evidence, proof],
  });
  return simulate(chain, deployment.escrow, data);
}
