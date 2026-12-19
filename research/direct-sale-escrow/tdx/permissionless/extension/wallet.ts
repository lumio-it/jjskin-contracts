import { type StreamProvider } from '@metamask/providers';
import {
  type Address,
  type Hex,
  createPublicClient,
  createWalletClient,
  custom,
  encodeFunctionData,
  erc20Abi,
  getAddress,
  isAddressEqual,
} from 'viem';
import { z } from 'zod';
import { circleUSDC } from '../../../extension/domain/ethereum.ts';
import { checkoutFees } from '../../../extension/infrastructure/checkout-fees.ts';
import { pendingOffer, restoreOpening, terminalEvidence } from '../orders.ts';
import { r7FundingCall, r7SettlementCall, selectR7Observer } from '../r7-client.ts';
import { checkQuote, type Config, intended, inspectOrder } from './order.ts';
import { paymentState, waitForObservation } from './receipt.ts';

const packetSchema = z.strictObject({
  signer: z.string().transform((s) => getAddress(s)),
  header: z
    .string()
    .max(4098)
    .regex(/^0x([a-f0-9]{2})+$/)
    .transform((s) => s as Hex),
  certificateSha256: z.string().regex(/^0x[a-f0-9]{64}$/),
  receipt: z.looseObject({}),
});
export type Step = 'approve' | 'fund' | 'settle';
export class WalletDeclined extends Error {}
type Call = { to: Address; data: Hex };
export function r7Wallet(provider: StreamProvider, config: Config, account: Address) {
  const transport = custom(provider, { retryCount: 0 });
  const chain = createPublicClient({ transport, cacheTime: 0 });
  const { order, version, quote } = intended(config);
  const { orderId, release, terms } = config;
  const { buyer, seller, amount } = order;
  const { escrow } = release;
  async function identity(who: Address) {
    const accounts = await provider.request({ method: 'eth_accounts' });
    if (
      (await chain.getChainId()) !== 1 ||
      !Array.isArray(accounts) ||
      typeof accounts[0] !== 'string' ||
      !isAddressEqual(getAddress(accounts[0]), who) ||
      !isAddressEqual(account, who)
    )
      throw Error('Select the expected wallet on Ethereum');
  }
  async function sign() {
    await identity(seller);
    if ((await inspectOrder(chain, config)).state !== 0) throw Error('Sale closed');
    const signature = await createWalletClient({ transport }).signTypedData({
      ...quote,
      account: seller,
    });
    const signed = { orderId, version, signature };
    await checkQuote(config, signed);
    return signed;
  }
  async function next() {
    await identity(buyer);
    const { head, state } = await inspectOrder(chain, config);
    if (state !== 0) throw Error('Sale closed');
    const ref = { address: circleUSDC, abi: erc20Abi, blockNumber: head.number } as const;
    const [balance, allowance] = await Promise.all([
      chain.readContract({ ...ref, functionName: 'balanceOf', args: [buyer] }),
      chain.readContract({ ...ref, functionName: 'allowance', args: [buyer, escrow] }),
    ]);
    if (balance < amount || (allowance !== 0n && allowance !== amount))
      throw Error('Check buyer balance or allowance');
    return allowance === 0n ? 'approve' : 'fund';
  }
  async function deposit(step: 'approve' | 'fund', signed: unknown, packet: unknown) {
    const signature = await checkQuote(config, signed);
    if ((await next()) !== step) throw Error('Order already updated');
    const source = packetSchema.parse(packet);
    const {
      opening,
      statement,
      signature: attestation,
    } = pendingOffer(source.receipt, release, orderId);
    const observer = await selectR7Observer(chain, release, source, { terms, orderId });
    if (
      observer.certificateSha256 !== source.certificateSha256 ||
      opening.started !== observer.anchor.timestamp
    )
      throw Error('Wrong observation');
    if (step === 'approve') {
      await observer.proof(statement, attestation);
      const call: Call = {
        to: circleUSDC,
        data: encodeFunctionData({
          abi: erc20Abi,
          functionName: 'approve',
          args: [escrow, amount],
        }),
      };
      if (BigInt((await chain.call({ ...call, account: buyer })).data ?? 0) !== 1n)
        throw Error('USDC approval failed');
      return { call };
    }
    await waitForObservation(chain, BigInt(opening.observed));
    const call = await r7FundingCall(chain, release, orderId, source.receipt, signature, observer);
    return { call, opening };
  }
  async function refund(saved: unknown, packet: unknown) {
    const { opening } = restoreOpening(saved, release, orderId);
    if ((await paymentState(chain, config)).phase !== 'funded') throw Error('Check finality');
    const source = packetSchema.parse(packet);
    const { receipt } = source;
    const { evidence } = terminalEvidence(receipt, orderId, order.offerId);
    if (
      receipt.buyerView !== true ||
      receipt.items !== terms.assetIds.length ||
      receipt.outcome !== 'failed' ||
      evidence.tradeId !== 0n ||
      evidence.tradeStartedAt !== 0n ||
      evidence.protectionEndsAt !== 0n
    )
      throw Error('Expected cancellation');
    const savedOrder = { opening, orderId };
    const observer = await selectR7Observer(chain, release, source, savedOrder);
    if (
      observer.certificateSha256 !== source.certificateSha256 ||
      evidence.requestStartedAt !== BigInt(observer.anchor.timestamp)
    )
      throw Error('Wrong observer');
    await waitForObservation(chain, evidence.observedAt);
    return { call: await r7SettlementCall(chain, release, savedOrder, receipt, observer) };
  }
  async function submit(
    step: Step,
    signed: unknown,
    packet: unknown,
    saved: unknown,
    before: (opening?: unknown) => Promise<void>,
    onHash: (hash: Hex) => Promise<void>,
  ) {
    await identity(buyer);
    const result =
      step === 'settle' ? await refund(saved, packet) : await deposit(step, signed, packet);
    const call: Call = result.call;
    const fees = await checkoutFees(
      chain,
      step,
      { account: buyer, ...call },
      config.maxFeePerGasWei,
    );
    await identity(buyer);
    await before('opening' in result ? result.opening : undefined);
    const hash = await provider
      .request({
        method: 'eth_sendTransaction',
        params: [{ ...call, ...fees, from: buyer, value: '0x0', chainId: '0x1' }],
      })
      .catch((error: unknown) => {
        if (typeof error === 'object' && error && 'code' in error && error.code === 4001)
          throw new WalletDeclined();
        throw error;
      });
    if (typeof hash !== 'string' || !/^0x[a-fA-F0-9]{64}$/.test(hash)) throw Error('Check wallet');
    await onHash(hash as Hex);
    const mined = await chain.waitForTransactionReceipt({
      hash: hash as Hex,
      pollingInterval: 1200,
      timeout: 90000,
    });
    const tx = await chain.getTransaction({
      blockHash: mined.blockHash,
      index: mined.transactionIndex,
    });
    if (
      mined.status !== 'success' ||
      tx.hash !== hash ||
      tx.blockHash !== mined.blockHash ||
      tx.value !== 0n ||
      !tx.to ||
      !isAddressEqual(tx.to, call.to) ||
      !isAddressEqual(tx.from, buyer) ||
      tx.input.toLowerCase() !== call.data.toLowerCase() ||
      tx.gas > BigInt(fees.gas) ||
      tx.maxFeePerGas === undefined ||
      tx.maxFeePerGas > BigInt(fees.maxFeePerGas) ||
      tx.maxPriorityFeePerGas === undefined ||
      tx.maxPriorityFeePerGas > BigInt(fees.maxPriorityFeePerGas)
    )
      throw Error('Review the mined transaction');
  }
  return { sign, next, submit, state: () => paymentState(chain, config) };
}
