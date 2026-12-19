// The caller selects the settlement domain. A network field in a quote cannot select it.
import { hashTypedData, keccak256, concat, numberToHex } from 'viem';
const fields = (s) =>
  s.split(' ').map((f) => {
    const [name, type] = f.split('/');
    return { name, type };
  });
const types = {
  Order: fields(
    'seller/address buyer/address sellerSteamId/uint64 buyerSteamId/uint64 offerId/uint64 assetIds/uint64[] amount/uint96 nonce/bytes32 fundBy/uint64',
  ),
  PendingOffer: fields(
    'orderId/bytes32 offerId/uint64 sellerSteamId/uint64 buyerSteamId/uint64 sellerItemsHash/bytes32 buyerItemsHash/bytes32 requestStartedAt/uint64 observedAt/uint64',
  ),
};

export function orderMessage(escrow, order, chainId) {
  if (chainId !== 23295 && chainId !== 1) throw Error('Unsupported settlement chain');
  return {
    domain: { name: 'CS2 Steam Trade Escrow', version: '3', chainId, verifyingContract: escrow },
    primaryType: /** @type {const} */ ('Order'),
    types: { Order: types.Order },
    message: order,
  };
}

export function quoteMessages({ escrow, order, started, observed }, chainId = 23295) {
  const sale = orderMessage(escrow, order, chainId);
  const orderId = hashTypedData(sale);
  const pending = {
    domain: sale.domain,
    primaryType: /** @type {const} */ ('PendingOffer'),
    types: { PendingOffer: types.PendingOffer },
    message: {
      orderId,
      offerId: order.offerId,
      sellerSteamId: order.sellerSteamId,
      buyerSteamId: order.buyerSteamId,
      sellerItemsHash: keccak256(
        concat(order.assetIds.map((a) => numberToHex(BigInt(a), { size: 32 }))),
      ),
      buyerItemsHash: keccak256('0x'),
      requestStartedAt: started,
      observedAt: observed,
    },
  };
  return { sale, pending, orderId, statement: hashTypedData(pending) };
}
