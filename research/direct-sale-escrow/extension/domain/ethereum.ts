import { display, validUnits } from './usdc.ts';

// Only a separately reviewed build for one attested deployment can enable USDC.
// No order, web page, storage record or remote feature flag can supply these pins.
interface BaseDeployment {
  escrow: string;
  verifier: string;
  escrowCodeHash: string;
  verifierCodeHash: string;
  orderId: string;
  validUntil: number;
  deploymentBlock?: number;
}
type Deployment = BaseDeployment &
  (
    | { kind: 'tdx'; units: string; workload: string; signer?: never; maxFeePerGasWei: number }
    | { kind?: undefined; signer: string; workload?: never }
  );
interface EthereumOrder {
  chainId: number;
  buyer: string;
  seller: string;
  contract: string;
  token: string;
  digest: string;
  amount: string;
  role: string;
  stage: string;
  closed: boolean;
  reference: string;
  hash?: string | null;
  finalizedBlock?: string;
}
export const ethereumDeployment: Deployment | null = null;
// Hard gas limits for the reviewed wallet calls.
export const checkoutGas = Object.freeze({ approve: 75_000n, fund: 325_000n, settle: 220_000n });
export const circleUSDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

export function matchesDeployment(
  order: EthereumOrder,
  deployment: Deployment | null = ethereumDeployment,
) {
  return (
    !!deployment && deployment.validUntil > Date.now() && matchesPinnedOrder(order, deployment)
  );
}

// A receipt can outlive the wallet review. Never use this predicate to sign or fund.
export function pinnedReceipt(digest: string, deployment: Deployment | null = ethereumDeployment) {
  if (!deployment || digest !== deployment.orderId) return false;
  const { escrow, verifier, signer, escrowCodeHash, verifierCodeHash, orderId, validUntil } =
    deployment;
  const address = /^0x[0-9a-f]{40}$/i;
  const hash = /^0x[0-9a-f]{64}$/i;
  const pinned = [escrow, verifier, circleUSDC];
  if (deployment.kind === 'tdx') {
    if (
      !validUnits(deployment.units) ||
      signer !== undefined ||
      !Number.isSafeInteger(deployment.deploymentBlock) ||
      (deployment.deploymentBlock ?? 0) <= 0 ||
      !hash.test(deployment.workload) ||
      BigInt(deployment.workload) === 0n
    )
      return false;
  } else {
    if (deployment.kind !== undefined || deployment.workload !== undefined) return false;
    pinned.push(deployment.signer);
  }
  return (
    pinned.every(
      (value) => typeof value === 'string' && address.test(value) && BigInt(value) !== 0n,
    ) &&
    new Set(pinned.map((value) => value.toLowerCase())).size === pinned.length &&
    [escrowCodeHash, verifierCodeHash, orderId].every(
      (value) => typeof value === 'string' && hash.test(value) && BigInt(value) !== 0n,
    ) &&
    Number.isSafeInteger(validUntil) &&
    validUntil > 0
  );
}

export function matchesPinnedOrder(
  order: Pick<
    EthereumOrder,
    'chainId' | 'digest' | 'buyer' | 'seller' | 'contract' | 'token' | 'amount'
  >,
  deployment: Deployment | null = ethereumDeployment,
) {
  if (!deployment || order?.chainId !== 1 || !pinnedReceipt(order.digest, deployment)) return false;
  const { escrow, verifier, signer } = deployment;
  const parties = [order.buyer, order.seller];
  const addresses = [...parties, escrow, verifier, circleUSDC];
  if (signer) addresses.push(signer);
  return (
    parties.every(
      (value) =>
        typeof value === 'string' && /^0x[0-9a-f]{40}$/i.test(value) && BigInt(value) !== 0n,
    ) &&
    new Set(addresses.map((address) => address.toLowerCase())).size === addresses.length &&
    order.contract === escrow &&
    order.token === circleUSDC &&
    order.amount === (deployment.kind === 'tdx' ? display(deployment.units) : '1.00')
  );
}

export function validEthereumStage(order: EthereumOrder) {
  if (order.closed || order.reference !== 'https://etherscan.io/address/' + order.contract)
    return false;
  if (order.stage === 'quote') return order.role === 'buyer' && !order.hash;
  if (order.stage === 'sign' || order.stage === 'signed')
    return order.role === 'seller' && !order.hash;
  if (!/^0x[0-9a-f]{64}$/i.test(order.hash ?? '')) return false;
  if (order.stage === 'mined') return order.role === 'buyer';
  return (
    order.role === 'seller' &&
    order.stage === 'funded' &&
    /^[1-9][0-9]*$/.test(order.finalizedBlock ?? '')
  );
}
