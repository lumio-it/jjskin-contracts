import { parseAbi } from 'viem';
export const escrowAbi = parseAbi([
  'struct Order { address seller; address buyer; uint64 sellerSteamId; uint64 buyerSteamId; uint64 offerId; uint64[] assetIds; uint96 amount; bytes32 nonce; uint64 fundBy; }',
  'function fundAndBind(Order order,bytes sellerSignature,uint64 requestStartedAt,uint64 observedAt,bytes proof)',
  'function hashOrder(Order order) view returns (bytes32)',
  'function EVIDENCE_TYPEHASH() view returns (bytes32)',
  'function paymentToken() view returns (address)',
  'function steamVerifier() view returns (address)',
  'function usedOffer(uint64 offerId) view returns (bool)',
  'function usedNonce(address seller,bytes32 nonce) view returns (bool)',
  'event FundedAndBound(bytes32 indexed orderId,address indexed seller,address indexed buyer,uint96 amount,uint64 offerId)',
  'function escrows(bytes32) view returns (address seller, uint96 amount, address buyer, uint8 state, uint64 boundAt, uint64 offerId)',
  'event Resolved(bytes32 indexed orderId, uint8 state, uint64 indexed tradeId)',
]);
