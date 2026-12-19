// No production wallet or live deployment. Chromium constructs the extension's
// typed messages. Each context has one disposable, separate test signer.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { build } from 'esbuild';
import { chromium } from 'playwright';
import {
  concatHex,
  encodePacked,
  erc20Abi,
  getAddress,
  hashTypedData,
  keccak256,
  numberToHex,
  sha256,
  toHex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { verifierVersion } from '../../extension/infrastructure/verifier-policy.ts';
import { circleUSDC as usdc } from '../../extension/ethereum.mjs';
import { localFork, mined } from '../replay/local-fork.mjs';
import { expectedOrderId, restoreOpening } from './orders.ts';
import {
  r7FundingCall,
  r7SettlementCall,
  r7RegistrationCall,
  reviewMigration,
  selectR7Observer,
} from './r7-client.ts';
import { openR7Observation } from './transport.mjs';
import { forkObserver, checkoutSource, steamResponses } from '../../test/fork-observer.mjs';
import { anchor } from './fork-utils.mjs';
import { refundBrowser } from './extension/browser.mjs';

const wallet = () => privateKeyToAccount(generatePrivateKey());
const artifact = (file, name) =>
  JSON.parse(
    readFileSync(
      (process.env.FOUNDRY_OUT ?? 'out') + '/' + file + '.sol/' + name + '.json',
      'utf8',
    ),
  );
const registry = artifact('R7.t', 'Registry7Harness');
const sale = artifact('R7.t', 'Sale7Harness');
const units = 12_345_678n;
const fixture = (n) => ({ guestId: toHex(n, { size: 32 }), workload: toHex(n + 10, { size: 32 }) });

async function browserWallet(browser, code, account) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.addScriptTag({ content: code });
  await page.exposeFunction('fixtureSign', async (message) => account.signTypedData(message));
  return (method, ...args) =>
    page.evaluate(({ method, args }) => window.fixtureSign(window.r7[method](...args)), {
      method,
      args,
    });
}

test(
  'R7 browser signatures, pinning, migration and two alternative exits',
  { timeout: 480000 },
  async (t) => {
    const browserProver =
      process.env.TLSN_WASM_DIR !== undefined
        ? await (await import('../../test/wasm-prover.mjs')).wasmProver(t)
        : undefined;
    const chain = await localFork(t);
    assert.match(chain.transport.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    const [operator] = await chain.getAddresses();
    const buyer = wallet(),
      seller = wallet();
    const browser = await chromium.launch({ headless: true });
    t.after(() => browser.close());
    const { outputFiles } = await build({
      entryPoints: ['extension/infrastructure/verifier-policy.ts'],
      bundle: true,
      format: 'iife',
      globalName: 'r7',
      write: false,
    });
    const sellerSign = await browserWallet(browser, outputFiles[0].text, seller);
    const buyerSign = await browserWallet(browser, outputFiles[0].text, buyer);
    const deploy = async ({ abi, bytecode }, args = []) =>
      getAddress(
        (
          await mined(
            chain,
            chain.deployContract({
              abi,
              bytecode: bytecode.object,
              account: operator,
              chain: null,
              args,
            }),
          )
        ).contractAddress,
      );
    const receipts = await deploy(artifact('RegistryCheckoutFixture', 'CheckoutTestReceipts'));
    const verifier = await deploy(registry, [receipts]);
    const escrow = await deploy(sale, [usdc, verifier]);
    const deploymentBlock = Number(await chain.getBlockNumber());
    const abiFor = (address) =>
      address === usdc ? erc20Abi : address === escrow ? sale.abi : registry.abi;
    const read = (address, functionName, ...args) =>
      chain.readContract({ address, abi: abiFor(address), functionName, args });
    const send = (address, functionName, args, account = operator) =>
      mined(
        chain,
        chain.writeContract({
          address,
          abi: abiFor(address),
          functionName,
          args,
          account,
          chain: null,
        }),
      );
    const balances = () =>
      Promise.all([buyer.address, escrow, seller.address].map((a) => read(usdc, 'balanceOf', a)));
    await chain.setBalance({ address: buyer.address, value: 10n ** 18n });
    await chain.request({ method: 'anvil_dealERC20', params: [buyer.address, usdc, toHex(units)] });
    // Test pins are taken from our local deployments. A real client must
    // supply independent build pins before it talks to a remote node.
    const deployment = {
      registry: verifier,
      escrow,
      escrowCodeHash: keccak256(await chain.getCode({ address: escrow })),
      registryCodeHash: keccak256(await chain.getCode({ address: verifier })),
    };
    const first = { ...deployment, ...fixture(1) },
      second = { ...deployment, ...fixture(2) };
    const submit = (call, account = operator) =>
      mined(chain, chain.sendTransaction({ chain: null, account, ...call }));
    const A = verifierVersion(first),
      B = verifierVersion(second);
    async function enroll(release) {
      const { guestId, workload } = release;
      const peer = await forkObserver(t, verifier, browserProver);
      const version = verifierVersion({ guestId, workload });
      await send(verifier, 'publish', [guestId, workload]);
      const boot = await anchor(chain);
      const { cert, signer } = peer;
      const identity = sha256(
        encodePacked(
          ['string', 'uint256', 'address', 'address', 'bytes32'],
          ['JJSKIN/TDX/register/v1', 1n, verifier, signer, cert],
        ),
      );
      const journal = concatHex([
        workload,
        identity,
        boot.hash,
        numberToHex(boot.time, { size: 8 }),
      ]);
      const seal = concatHex(['0xe71e6620', guestId, sha256(journal), '0x' + '00'.repeat(192)]);
      const registration = { signer, cert, header: boot.header, journal, seal };
      await assert.rejects(
        r7RegistrationCall(chain, release, { ...registration, cert: keccak256(cert) }),
        /Registration mismatch/,
      );
      await submit(await r7RegistrationCall(chain, release, registration));
      const retire = async () => {
        await send(verifier, 'retire', [signer, peer.retirement]);
        assert.equal(await read(verifier, 'active', version, signer), false);
      };
      return { peer, signer, release, retire };
    }

    async function observe(node, block, request, delivery) {
      const { peer, release, signer } = node;
      const observer = await openR7Observation(
        chain,
        release,
        { ...peer.endpoint, header: block.header, signer },
        request,
      );
      try {
        for (const body of steamResponses(request, delivery)) {
          await peer.prove(body, observer.forward);
        }
        return { receipt: await observer.receipt(), observer };
      } finally {
        observer.close();
      }
    }

    const nodeA = await enroll(first);
    let checkout;
    let browserSource;
    async function fund(offer, assetIds, amount) {
      const block = await anchor(chain);
      const intent = {
        buyer: buyer.address,
        seller: seller.address,
        escrow,
        offer,
        challenge: keccak256(toHex(offer)).slice(2),
        units: amount.toString(),
        deadline: block.time + 900,
      };
      const terms = {
        intent,
        buyerSteamId: '76561197960265809',
        sellerSteamId: '76561197960265770',
        assetIds,
      };
      const orderId = expectedOrderId(terms, first);
      const opening = {
        ...terms,
        orderId,
        started: block.time,
        observed: block.time,
        expiry: intent.deadline,
      };
      const { order } = restoreOpening(opening, first, orderId);
      assert.equal(await read(escrow, 'hashOrder', order), orderId);
      await assert.rejects(
        sellerSign('versionedQuote', escrow, order, B, first),
        /reviewed release/,
      );
      if (offer === '1002') {
        const pins = {
          release: first,
          terms,
          orderId,
          item: 'Dual Berettas | BorDeux (Well-Worn)',
          classId: '7993037774',
          deploymentBlock,
          maxFeePerGasWei: 3000000000,
          mode: 'fork',
        };
        let last;
        const reads = [];
        browserSource = async (phase) => {
          assert.equal(phase, 'pending');
          const fresh = await anchor(chain);
          reads.push(fresh.hash);
          last = { ...opening, started: fresh.time, observed: fresh.time };
          return checkoutSource(nodeA, fresh, terms, false);
        };
        checkout = await refundBrowser(t, chain, pins, buyer, seller, async (phase, observe) =>
          observe(await browserSource(phase)),
        );
        await checkout.fund();
        assert.ok(reads.length >= 2);
        assert.equal(new Set(reads).size, reads.length);
        t.diagnostic(
          'No files. Both profiles synced one signature. Pay fetched distinct Steam observations before approval and deposit.',
        );
        return { orderId, opening: last };
      }
      const { receipt, observer } = await observe(nodeA, block, { orderId, terms });
      assert.deepEqual(receipt.opening, opening);
      const quote = await sellerSign('versionedQuote', escrow, order, A, first);
      await send(usdc, 'approve', [escrow, amount], buyer);
      await submit(await r7FundingCall(chain, first, orderId, receipt, quote, observer), buyer);
      return { orderId, opening };
    }
    const original = await fund('1001', ['31', '42'], units);
    const { orderId } = original;
    assert.deepEqual(await balances(), [0n, units, 0n]);
    // A second order for the same wallets must keep its own policy and collateral.
    const otherAmount = 1_000_000n;
    await chain.request({
      method: 'anvil_dealERC20',
      params: [buyer.address, usdc, toHex(otherAmount)],
    });
    const sibling = await fund('1002', ['44'], otherAmount);
    const nodeB = await enroll(second);
    assert.deepEqual(await read(escrow, 'policies', orderId), [A, 0n, 0n]);
    const before = await anchor(chain);
    const stale = await observe(nodeA, before, original);
    const staleStatement = await read(escrow, 'hashEvidence', orderId, stale.receipt.evidence);
    await stale.observer.proof(staleStatement, stale.receipt.signature);
    const deadline = BigInt(before.time) + 3600n;
    const reviewed = await reviewMigration(chain, second, nodeB.signer, original, deadline);
    assert.equal(
      hashTypedData(reviewed),
      await read(escrow, 'hashMigration', orderId, B, deadline),
    );
    const { fromVersion, epoch: round, toVersion } = reviewed.message;
    const args = [
      'migrationConsent',
      escrow,
      orderId,
      { version: fromVersion, epoch: round },
      toVersion,
      second,
      deadline,
    ];
    const sellerSig = await sellerSign(...args);
    await assert.rejects(
      chain.simulateContract({
        account: operator,
        address: escrow,
        abi: sale.abi,
        functionName: 'migrate',
        args: [orderId, B, deadline, sellerSig, '0x'],
      }),
      /InvalidSignature/,
    );
    const buyerSig = await buyerSign(...args);
    await send(escrow, 'migrate', [orderId, B, deadline, sellerSig, buyerSig]);
    const [version, epoch, changed] = await read(escrow, 'policies', orderId);
    assert.equal(version, B);
    assert.equal(epoch, 1n);
    assert.deepEqual(await balances(), [0n, units + otherAmount, 0n]);
    assert.deepEqual(await read(escrow, 'policies', sibling.orderId), [A, 0n, 0n]);
    await assert.rejects(
      chain.simulateContract({
        account: operator,
        address: escrow,
        abi: sale.abi,
        functionName: 'migrate',
        args: [sibling.orderId, B, deadline, sellerSig, buyerSig],
      }),
      /InvalidSignature/,
    );
    await assert.rejects(
      stale.observer.proof(staleStatement, stale.receipt.signature),
      /policy changed/,
    );
    await chain.setNextBlockTimestamp({ timestamp: changed + 12n });
    await chain.mine({ blocks: 1 });
    const check = await anchor(chain);
    await assert.rejects(
      selectR7Observer(chain, first, { signer: nodeA.signer, header: check.header }, original),
      /policy mismatch/,
    );

    async function settle(node, funded, block, delivered) {
      const delivery = delivered ? { init: Number(changed), end: block.time } : undefined;
      const { receipt, observer } = await observe(node, block, funded, delivery);
      assert.equal(receipt.outcome, delivered ? 'delivered' : 'failed');
      const call = await r7SettlementCall(chain, node.release, funded, receipt, observer);
      if (funded === sibling) {
        browserSource = async (phase) => {
          assert.equal(phase, 'cancelled');
          return checkoutSource(node, block, funded.opening, true);
        };
        await checkout.settle(call);
        t.diagnostic(
          'Installed R7 extension, two profiles, TLSNotary, exact approval, deposit and finalized refund. Fork only.',
        );
      } else {
        await submit(call);
      }
      await assert.rejects(
        r7SettlementCall(chain, node.release, funded, receipt, observer),
        /not funded/,
      );
    }
    // Replace the signing node without migrating the second order.
    await nodeA.retire();
    const replacement = await enroll(first);
    assert.notEqual(replacement.signer, nodeA.signer);
    assert.notEqual(replacement.peer.cert, nodeA.peer.cert);
    const fresh = await anchor(chain);
    await assert.rejects(
      selectR7Observer(chain, first, { signer: nodeA.signer, header: fresh.header }, sibling),
      /Inactive R7 observer/,
    );
    await settle(replacement, sibling, fresh, false);
    assert.deepEqual(await read(escrow, 'policies', sibling.orderId), [A, 0n, 0n]);
    t.diagnostic('The buyer refunded through a replacement signer without a new seller signature.');
    t.diagnostic(
      'Same wallets, separate order. Cross-order consent rejected. A refunded 1 USDC without touching B.',
    );
    assert.deepEqual(await balances(), [otherAmount, units, 0n]);
    t.diagnostic(
      'Two isolated Chromium contexts authorized the same A to B transition. 12.345678 USDC stayed locked.',
    );
    const checkpoint = await chain.snapshot();
    for (const delivered of [false, true]) {
      if (delivered) {
        await chain.revert({ id: checkpoint });
        const protectedAt = await anchor(chain);
        const end = Number(changed + 60n);
        assert.ok(protectedAt.time < end);
        const { receipt, observer } = await observe(nodeB, protectedAt, original, {
          init: Number(changed),
          end,
        });
        assert.equal(receipt.outcome, 'protected');
        assert.equal(receipt.recheckAt, end);
        assert.equal(receipt.signature, undefined);
        await assert.rejects(r7SettlementCall(chain, nodeB.release, original, receipt, observer));
        assert.deepEqual(await balances(), [otherAmount, units, 0n]);
        t.diagnostic(
          'Protected delivery stayed locked until the exact Steam settlement timestamp.',
        );
      }
      await chain.setNextBlockTimestamp({ timestamp: changed + 60n });
      await chain.mine({ blocks: 1 });
      const block = await anchor(chain);
      await settle(nodeB, original, block, delivered);
      assert.deepEqual(
        await balances(),
        delivered ? [otherAmount, 0n, units] : [otherAmount + units, 0n, 0n],
      );
      t.diagnostic(delivered ? 'Seller paid in full' : 'Buyer refunded in full');
    }
  },
);
