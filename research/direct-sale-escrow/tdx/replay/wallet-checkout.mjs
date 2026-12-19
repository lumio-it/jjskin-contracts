// Browser-safe. Only the extension's private session supplies a checked quote.
import {
  createPublicClient,
  createWalletClient,
  custom,
  encodeFunctionData,
  erc20Abi,
  isAddressEqual,
  keccak256,
  parseEventLogs,
  sha256,
  concatHex,
  stringToHex,
  numberToHex,
  verifyTypedData,
} from 'viem';
import { escrowAbi } from './escrow-abi.mjs';
import { quoteMessages } from './quote.mjs';
import {
  checkoutGas,
  ethereumDeployment,
  matchesDeployment,
  matchesPinnedOrder,
} from '../../extension/ethereum.mjs';

import { checkPending, verifyRegistryTerms } from './registry-checkout.mjs';

import { display, validUnits } from '../../exchange/protocol.mjs';
export class CheckoutError extends Error {}
function check(ok, text = 'The signed order could not be verified. Refresh it in Steam.') {
  if (!ok) throw new CheckoutError(text);
}

// The private mapping never reaches the Steam DOM or a block explorer.
function checkSteamMapping(view, { salt, buyerSteamId, sellerSteamId }, order) {
  check(/^[0-9a-f]{64}$/.test(salt) && BigInt('0x' + salt) > 0n);
  const alias = (kind, id) => {
    check(typeof id === 'string' && /^[1-9][0-9]{0,19}$/.test(id));
    const data = concatHex([
      stringToHex('sapphire-steam-test/v1'),
      '0x' + salt,
      numberToHex(kind, { size: 1 }),
      numberToHex(BigInt(id), { size: 8 }),
    ]);
    return BigInt(sha256(data).slice(0, 18)).toString();
  };
  check(
    alias(2, view.id) === order.offerId &&
      alias(1, buyerSteamId) === order.buyerSteamId &&
      alias(1, sellerSteamId) === order.sellerSteamId &&
      alias(3, view.assets[0]) === order.assetIds[0],
  );
}

// Keep only the opening needed by a new observer. Never persist the wallet request.
export function recoveryData(record, deployment = ethereumDeployment) {
  if (record.order.chainId !== 1 || deployment?.kind !== 'tdx') return;
  check(matchesDeployment(record.order, deployment));
  return JSON.stringify(verifyRegistryTerms(record.order, record.checkout, deployment));
}

export async function verifyCheckout(record, deployment = ethereumDeployment) {
  checkExpiry(record);
  if (record.order.chainId === 1) check(matchesDeployment(record.order, deployment));
  await verifySignedTerms(record, deployment);
}

function checkExpiry(record) {
  const { expires, order: view } = record;
  check(
    expires > Date.now() && expires <= Date.now() + 300000 && expires <= view.fundBy * 1000,
    'Quote expired. Refresh it in Steam.',
  );
}

// The seller needs the original signatures after the short buyer checkout has
// expired. Only the buyer path above can authorize a new wallet request.
export async function verifySignedTerms(record, deployment) {
  return verifyTerms(record, deployment, false);
}

export async function verifySellerRequest(record, deployment = ethereumDeployment) {
  checkExpiry(record);
  check(matchesDeployment(record.order, deployment));
  return verifyTerms(record, deployment, true);
}

// Read-only, including after finality. The original Steam mapping, verifier
// statement and seller order must still match the exact reviewed offer.
export async function verifySellerReceipt(record, signature, deployment) {
  const sale = await verifyTerms(record, deployment, true);
  check(await verifyTypedData({ ...sale, address: record.order.seller, signature }));
}

async function verifyTerms({ order: view, checkout, expires }, deployment, signing) {
  const ethereum = view?.chainId === 1;
  check(
    (view?.chainId === 23295 || (ethereum && matchesPinnedOrder(view, deployment))) &&
      (signing
        ? ethereum && view.role === 'seller' && view.stage === 'sign'
        : view.role === 'buyer' && view.stage === 'quote') &&
      !view.closed &&
      !view.hash &&
      view.assets.length === 1 &&
      (ethereum || view.amount === '1.00') &&
      checkout,
  );
  const { deal } = checkout;
  const { order, escrow, sellerSignature, signer, proof, started, observed } = deal;
  check(
    view.contract === escrow &&
      view.fundBy === order.fundBy &&
      view.buyer === order.buyer &&
      view.seller === order.seller &&
      !isAddressEqual(order.buyer, order.seller) &&
      !isAddressEqual(escrow, view.token) &&
      order.assetIds.length === 1 &&
      validUnits(order.amount) &&
      view.amount === display(order.amount),
  );
  check(
    Number.isSafeInteger(started) &&
      Number.isSafeInteger(observed) &&
      started <= observed &&
      observed - started <= 300 &&
      observed * 1000 <= Date.now() &&
      expires <= (started + 3600) * 1000,
  );
  if (ethereum) {
    check(checkout.verifier === deployment.verifier);
    check(
      Number.isSafeInteger(expires) &&
        expires > observed * 1000 &&
        expires <= order.fundBy * 1000 &&
        expires <= deployment.validUntil &&
        expires <= (started + 300) * 1000,
    );
    if (deployment.kind === 'tdx') {
      verifyRegistryTerms(view, checkout, deployment);
    } else {
      check(signer === deployment.signer);
      checkSteamMapping(view, checkout.mapping, order);
    }
  }
  const { sale, pending, orderId, statement } = quoteMessages(deal, view.chainId);
  check(orderId === view.digest && orderId === deal.orderId && statement === deal.statement);
  if (signing) check(sellerSignature === undefined);
  else check(await verifyTypedData({ ...sale, address: order.seller, signature: sellerSignature }));
  if (!ethereum || deployment.kind !== 'tdx') {
    check(await verifyTypedData({ ...pending, address: signer, signature: proof }));
  }
  return sale;
}

export async function checkRuntime(client, blockNumber, deployment) {
  for (const [address, expected] of [
    [deployment.escrow, deployment.escrowCodeHash],
    [deployment.verifier, deployment.verifierCodeHash],
  ]) {
    const code = await client.getCode({ address, blockNumber });
    check(
      code && code !== '0x' && keccak256(code) === expected,
      'The Ethereum deployment does not match the reviewed contracts.',
    );
  }
}

// No ERC-20 approval, escrow transaction or Steam action exists on the seller path.
export function sellerQuote(provider, record, deployment = ethereumDeployment) {
  const transport = custom(provider, { retryCount: 0 });
  const client = createPublicClient({ cacheTime: 0, transport });
  const { seller, contract, digest } = record.order;
  async function identity() {
    check((await client.getChainId()) === 1, 'Select Ethereum mainnet in MetaMask.');
    const [selected] = await provider.request({ method: 'eth_accounts' });
    check(
      selected && isAddressEqual(selected, seller),
      'Select the seller payout wallet in MetaMask.',
    );
  }
  async function inspect() {
    const sale = await verifySellerRequest(record, deployment);
    await identity();
    const block = await client.getBlock({ blockTag: 'latest' });
    check(
      block.timestamp >= BigInt(record.checkout.deal.observed) &&
        block.timestamp <= BigInt(sale.message.fundBy),
      'Refresh the offer before signing.',
    );
    await checkRuntime(client, block.number, deployment);
    const read = (address, abi, functionName, ...args) =>
      client.readContract({ address, abi, functionName, args, blockNumber: block.number });
    const escrow = (name, ...args) => read(contract, escrowAbi, name, ...args);
    const [hash, token, verifier, signer, used, usedNonce] = await Promise.all([
      escrow('hashOrder', sale.message),
      escrow('paymentToken'),
      escrow('steamVerifier'),
      checkPending(client, block.number, record, deployment),
      escrow('usedOffer', sale.message.offerId),
      escrow('usedNonce', seller, sale.message.nonce),
    ]);
    check(
      hash === digest &&
        isAddressEqual(token, record.order.token) &&
        isAddressEqual(verifier, deployment.verifier) &&
        isAddressEqual(signer, record.checkout.deal.signer) &&
        !used &&
        !usedNonce,
    );
    return 'sign';
  }
  async function sign() {
    await inspect();
    const sale = await verifySellerRequest(record, deployment);
    await identity();
    const signature = await createWalletClient({ transport }).signTypedData({
      ...sale,
      account: seller,
    });
    check(await verifyTypedData({ ...sale, address: seller, signature }));
    checkExpiry(record);
    return signature;
  }
  return { inspect, sign };
}

export function verifyDepositEvents(receipt, deal, token) {
  const { escrow, orderId, order } = deal;
  const amount = BigInt(order.amount);
  const event = (address, abi, eventName) => {
    const events = parseEventLogs({
      abi,
      logs: receipt.logs.filter((log) => isAddressEqual(log.address, address)),
      eventName,
      strict: true,
    });
    check(events.length === 1);
    return events[0].args;
  };
  const transfer = event(token, erc20Abi, 'Transfer');
  const funded = event(escrow, escrowAbi, 'FundedAndBound');
  check(
    isAddressEqual(transfer.from, order.buyer) &&
      isAddressEqual(transfer.to, escrow) &&
      transfer.value === amount,
  );
  check(
    funded.orderId === orderId &&
      funded.offerId === BigInt(order.offerId) &&
      funded.amount === amount &&
      isAddressEqual(funded.buyer, order.buyer) &&
      isAddressEqual(funded.seller, order.seller),
  );
}

// MetaMask extension connections can reject eth_maxPriorityFeePerGas (-32601).
// Use the median of five per-block median tips so a single spike cannot set it.
async function priorityFee(client) {
  const history = await client.getFeeHistory({
    blockCount: 5,
    blockTag: 'latest',
    rewardPercentiles: [50],
  });
  const rewards = history.reward;
  check(
    rewards?.length === 5 &&
      rewards.every((row) => row.length === 1 && typeof row[0] === 'bigint' && row[0] >= 0n),
    'Wallet fee history is incomplete. Check the Ethereum network and retry.',
  );
  return rewards.map(([tip]) => tip).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))[2];
}

// Only the reviewed build sets the fee ceiling. A quote cannot change it.
export async function checkoutFees(client, stage, transaction, cap) {
  const message = 'Network costs exceed the reviewed fee limit. Wait and refresh the quote.';
  check(Number.isSafeInteger(cap) && cap > 0, 'Missing reviewed fee limit.');
  const maxFee = BigInt(cap);
  const gas = checkoutGas[stage];
  const [head, priority, estimate] = await Promise.all([
    client.getBlock({ blockTag: 'latest' }),
    priorityFee(client),
    client.estimateGas(transaction),
  ]);
  check(
    typeof head.baseFeePerGas === 'bigint' &&
      priority >= 0n &&
      head.baseFeePerGas + priority <= maxFee,
    message,
  );
  check(estimate > 0n && estimate <= gas, 'Transaction exceeds the reviewed gas limit.');
  return {
    gas: numberToHex(gas),
    maxFeePerGas: numberToHex(maxFee),
    maxPriorityFeePerGas: numberToHex(priority),
  };
}

export function walletCheckout(provider, record, deployment = ethereumDeployment) {
  const {
    order: view,
    checkout: { deal, verifier },
  } = record;
  const { escrow, order, orderId, started, observed, proof, sellerSignature } = deal;
  const { buyer, seller } = order;
  const amount = BigInt(order.amount);
  const token = view.token;
  const chainId = view.chainId;
  const ethereum = chainId === 1;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom(provider, { retryCount: 0 }),
  });
  let minedBlock = 0n;
  let checkedBlock;
  async function identity() {
    check(
      (await client.getChainId()) === chainId,
      ethereum
        ? 'Select Ethereum mainnet in MetaMask.'
        : 'Select Sapphire testnet (23295) in MetaMask.',
    );
    const accounts = await provider.request({ method: 'eth_accounts' });
    check(
      accounts.length > 0 && isAddressEqual(accounts[0], buyer),
      'Select the buyer wallet shown above in MetaMask.',
    );
  }
  async function inspect() {
    await verifyCheckout(record, deployment);
    await identity();
    // MetaMask can return a cached head from just before a mined approval.
    const head = await client.getBlockNumber();
    const blockNumber = head < minedBlock ? minedBlock : head;
    checkedBlock = blockNumber;
    const read = (address, abi, functionName, ...args) =>
      client.readContract({ address, abi, functionName, args, blockNumber });
    const sale = (name, ...args) => read(escrow, escrowAbi, name, ...args);
    const erc = (name, ...args) => read(token, erc20Abi, name, ...args);
    if (ethereum) {
      await checkRuntime(client, blockNumber, deployment);
      const block = await client.getBlock({ blockNumber });
      check(
        block.timestamp >= BigInt(observed) &&
          block.timestamp <= BigInt(order.fundBy) &&
          block.timestamp - BigInt(started) <= 300n,
        'Refresh the Steam proof for Ethereum.',
      );
    }
    const [
      asset,
      adapter,
      signer,
      digest,
      symbol,
      decimals,
      supply,
      used,
      row,
      balance,
      locked,
      allowance,
    ] = await Promise.all([
      sale('paymentToken'),
      sale('steamVerifier'),
      checkPending(client, blockNumber, record, deployment),
      sale('hashOrder', order),
      erc('symbol'),
      erc('decimals'),
      erc('totalSupply'),
      sale('usedOffer', BigInt(order.offerId)),
      sale('escrows', orderId),
      erc('balanceOf', buyer),
      erc('balanceOf', escrow),
      erc('allowance', buyer, escrow),
    ]);
    check(
      isAddressEqual(asset, token) &&
        isAddressEqual(adapter, verifier) &&
        isAddressEqual(signer, deal.signer) &&
        digest === orderId &&
        symbol === (ethereum ? 'USDC' : 'fUSDC') &&
        decimals === 6 &&
        (ethereum ? supply >= amount : supply === amount),
    );
    if (row[3] === 1) {
      check(
        used &&
          isAddressEqual(row[0], seller) &&
          row[1] === amount &&
          isAddressEqual(row[2], buyer) &&
          row[5] === BigInt(order.offerId) &&
          (ethereum ? locked >= amount : balance === 0n && locked === amount) &&
          allowance === 0n,
      );
      return 'funded';
    }
    check(
      row[3] === 0 &&
        !used &&
        (ethereum ? balance >= amount : locked === 0n && balance === amount) &&
        [0n, amount].includes(allowance),
    );
    if (ethereum) check(!(await sale('usedNonce', seller, order.nonce)));
    return allowance === 0n ? 'approve' : 'fund';
  }
  async function submit(stage, onSubmitted) {
    check(
      ['approve', 'fund'].includes(stage) && (await inspect()) === stage,
      'Order state changed. Refresh before continuing.',
    );
    const approve = stage === 'approve';
    const to = approve ? token : escrow;
    const data = encodeFunctionData(
      approve
        ? { abi: erc20Abi, functionName: 'approve', args: [escrow, amount] }
        : {
            abi: escrowAbi,
            functionName: 'fundAndBind',
            args: [order, sellerSignature, started, observed, proof],
          },
    );
    check(
      await client.getCode({ address: to, blockTag: 'latest' }),
      'MetaMask cannot see the contract yet. Wait for the network to sync and reopen the quote.',
    );
    // Check the exact call on the selected chain before presenting it to the wallet.
    const { data: result } = await client.call({
      account: buyer,
      to,
      data,
      blockNumber: checkedBlock,
    });
    check(
      result && (approve ? BigInt(result) === 1n : result === orderId),
      'The wallet could not simulate this deposit. Refresh the quote and check the network.',
    );
    const fees =
      ethereum && deployment.kind === 'tdx'
        ? await checkoutFees(
            client,
            stage,
            { account: buyer, to, data },
            deployment.maxFeePerGasWei,
          )
        : {};
    await identity();
    check(Date.now() < record.expires);
    const hash = await provider.request({
      method: 'eth_sendTransaction',
      params: [
        { from: buyer, to, data, chainId: ethereum ? '0x1' : '0x5aff', value: '0x0', ...fees },
      ],
    });
    check(/^0x[0-9a-f]{64}$/i.test(hash));
    await onSubmitted(hash);
    const receipt = await client.waitForTransactionReceipt({
      hash,
      pollingInterval: 1200,
      timeout: 90000,
    });
    check(
      receipt.transactionHash === hash && receipt.status === 'success',
      'The wallet transaction failed. Check its receipt before retrying.',
    );
    // Some providers retain a pending copy when looking up by hash. Read
    // the mined transaction at its actual position in the receipt block.
    const tx = await client.getTransaction({
      blockHash: receipt.blockHash,
      index: receipt.transactionIndex,
    });
    check(
      tx.hash === hash && tx.blockHash === receipt.blockHash,
      'The wallet has not synced the transaction block. Check its receipt before retrying.',
    );
    check(
      tx.value === 0n && isAddressEqual(tx.from, buyer) && isAddressEqual(tx.to, to),
      'The payment accounts or native value changed.',
    );
    check(
      tx.input.toLowerCase() === data.toLowerCase(),
      'The wallet changed the requested call. Check the amount and recipient in MetaMask.',
    );
    if (fees.gas) {
      check(
        tx.gas <= BigInt(fees.gas) &&
          tx.maxFeePerGas <= BigInt(fees.maxFeePerGas) &&
          tx.maxPriorityFeePerGas <= BigInt(fees.maxPriorityFeePerGas),
        'Wallet changed a fee limit. Check the mined receipt before continuing.',
      );
    }
    if (ethereum && !approve) verifyDepositEvents(receipt, deal, token);
    minedBlock = receipt.blockNumber;
    const next = await inspect();
    check(
      next === (approve ? 'fund' : 'funded'),
      'The transaction was mined but the expected balance change could not be verified.',
    );
    return next;
  }
  return { inspect, submit };
}
