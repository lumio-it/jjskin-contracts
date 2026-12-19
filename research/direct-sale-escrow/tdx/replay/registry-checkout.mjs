// A reviewed build chooses the authority. No checkout response can choose a policy.
import { isAddressEqual, parseAbi, slice, zeroAddress } from 'viem';
import { restoreOpening, selectObserver } from '../permissionless/client.ts';

const abi = parseAbi([
  'function signer() view returns (address)',
  'function WORKLOAD() view returns (bytes32)',
]);

export function registryPins(deployment) {
  if (deployment?.kind !== 'tdx') throw Error('Expected a reviewed observer registry');
  return {
    escrow: deployment.escrow,
    registry: deployment.verifier,
    escrowCodeHash: deployment.escrowCodeHash,
    registryCodeHash: deployment.verifierCodeHash,
    workload: deployment.workload,
  };
}

// Reconstruct from the trader's Steam view, independently of the public aliases.
// This function only checks the order. Every signing or spending action also
// requires a live registry check through checkPending.
export function verifyRegistryTerms(view, checkout, deployment) {
  const { deal, mapping, certificateSha256 } = checkout;
  const { order, signer, proof, started, observed } = deal;
  if (
    typeof proof !== 'string' ||
    !/^0x[\da-f]{130}(?:[\da-f]{2}){1,2048}$/i.test(proof) ||
    !/^0x[\da-f]{64}$/i.test(certificateSha256) ||
    !/^0x[\da-f]{40}$/i.test(signer) ||
    [zeroAddress, view.buyer, view.seller, view.token, view.contract, deployment.verifier].some(
      (address) => isAddressEqual(signer, address),
    )
  )
    throw Error('Invalid observer identity or proof');
  const opening = {
    ...mapping,
    intent: {
      offer: view.id,
      units: order.amount,
      buyer: view.buyer,
      seller: view.seller,
      escrow: view.contract,
      deadline: view.fundBy,
      challenge: order.nonce.slice(2),
    },
    assetIds: view.assets,
    started,
    observed,
    orderId: view.digest,
  };
  const rebuilt = restoreOpening(opening, registryPins(deployment), view.digest);
  if (rebuilt.statement !== deal.statement) throw Error('Different pending offer');
  return rebuilt.opening;
}

export async function checkPending(client, blockNumber, record, deployment) {
  const { deal, verifier, certificateSha256 } = record.checkout;
  if (deployment?.kind !== 'tdx') {
    return client.readContract({ address: verifier, abi, functionName: 'signer', blockNumber });
  }
  const observer = await selectObserver(
    client,
    registryPins(deployment),
    deal.signer,
    slice(deal.proof, 65),
  );
  if (
    observer.certificateSha256 !== certificateSha256 ||
    observer.anchor.timestamp !== deal.started
  )
    throw Error('Observer certificate or time differs from the registered observation');
  const checked = await observer.proof(deal.statement, slice(deal.proof, 0, 65));
  if (checked !== deal.proof) throw Error('Different observation proof');
  return observer.signer;
}

// Receipt readers check the pinned runtime hashes separately. A finalized
// deposit or payout remains readable after the funding observer is retired.
export async function checkAuthority(client, blockNumber, deployment) {
  const read = { address: deployment.verifier, abi, blockNumber };
  if (deployment.kind === 'tdx') {
    const measurement = await client.readContract({ ...read, functionName: 'WORKLOAD' });
    if (measurement !== deployment.workload) throw Error('Different observer workload');
  } else {
    const signer = await client.readContract({ ...read, functionName: 'signer' });
    if (!isAddressEqual(signer, deployment.signer)) throw Error('Different escrow signer');
  }
}
