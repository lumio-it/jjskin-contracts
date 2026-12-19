// Only methods and events used by the R7 checkout. Compare these with the
// compiled Solidity artifacts in test/contract-interface.mjs.
import { parseAbi } from 'viem';
import { settlementFunctions } from './settlement.ts';

export const r7Abi = parseAbi([
  ...settlementFunctions,
  'struct Order { address seller; address buyer; uint64 sellerSteamId; uint64 buyerSteamId; uint64 offerId; uint64[] assetIds; uint96 amount; bytes32 nonce; uint64 fundBy; }',
  'function fundAndBind(Order,bytes32,bytes,uint64,uint64,bytes) returns (bytes32)',
  'function register(bytes32,address,bytes32,bytes,bytes)',
  'function paymentToken() view returns (address)',
  'function steamVerifier() view returns (address)',
  'function versions(bytes32) view returns (bytes32,bytes32)',
  'function active(bytes32,address) view returns (bool)',
  'function observers(bytes32,address) view returns (bytes32,uint64,uint64)',
  'function verify(bytes32,uint64,bytes32,uint64,bytes) view returns (bool)',
  'function policies(bytes32) view returns (bytes32,uint64,uint64)',
  'function hashQuote(Order,bytes32) view returns (bytes32)',
  'function hashOrder(Order) view returns (bytes32)',
  'function usedOffer(address,uint64) view returns (bool)',
  'function usedNonce(address,bytes32) view returns (bool)',
  'event FundedAndBound(bytes32 indexed orderId,address indexed seller,address indexed buyer,uint96 amount,uint64 offerId)',
  'event Resolved(bytes32 indexed orderId,uint8 state,uint64 indexed tradeId)',
]);
