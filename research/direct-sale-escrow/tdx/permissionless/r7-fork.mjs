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
  hexToBytes,
  keccak256,
  numberToHex,
  sha256,
  toHex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { verifierVersion } from '../../extension/infrastructure/verifier-policy.ts';
import { circleUSDC as usdc } from '../../extension/ethereum.mjs';
import { localFork, mined } from '../replay/local-fork.mjs';
import { expectedOrderId, restoreOpening, tradeAlias } from './orders.ts';
import {
  r7FundingCall,
  r7SettlementCall,
  r7RegistrationCall,
  reviewMigration,
  selectR7Observer,
} from './r7-client.ts';
import { openR7Observation } from './transport.mjs';
import { fixtureObserver, fixtureWorker } from './observer-fixture.mjs';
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
  { timeout: 260000 },
  async (t) => {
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
      const peer = await fixtureObserver(t);
      const node = wallet();
      const version = verifierVersion({ guestId, workload });
      await send(verifier, 'publish', [guestId, workload]);
      const boot = await anchor(chain);
      const { cert } = peer;
      const identity = sha256(
        encodePacked(
          ['string', 'uint256', 'address', 'address', 'bytes32'],
          ['JJSKIN/TDX/register/v1', 1n, verifier, node.address, cert],
        ),
      );
      const journal = concatHex([
        workload,
        identity,
        boot.hash,
        numberToHex(boot.time, { size: 8 }),
      ]);
      const seal = concatHex(['0xe71e6620', guestId, sha256(journal), '0x' + '00'.repeat(192)]);
      const signer = node.address;
      const registration = { signer, cert, header: boot.header, journal, seal };
      await assert.rejects(
        r7RegistrationCall(chain, release, { ...registration, cert: keccak256(cert) }),
        /Registration mismatch/,
      );
      await submit(await r7RegistrationCall(chain, release, registration));
      const sign = async (block, epoch, statement) => {
        const hash = keccak256(
          encodePacked(
            ['string', 'bytes32', 'uint64', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32'],
            [
              'JJSKIN/TDX/observe/r7',
              version,
              epoch,
              1n,
              verifier,
              block.hash,
              BigInt(block.time),
              statement,
            ],
          ),
        );
        return node.sign({ hash });
      };
      const retire = async () => {
        const hash = keccak256(
          encodePacked(
            ['string', 'uint256', 'address', 'address'],
            ['JJSKIN/TDX/retire/v1', 1n, verifier, signer],
          ),
        );
        await send(verifier, 'retire', [signer, await node.sign({ hash })]);
        assert.equal(await read(verifier, 'active', version, signer), false);
      };
      return { peer, signer, sign, version, release, retire };
    }

    // Exercise real certificate pinning and R7 transport with synthetic MPC
    // frames. The fixture checks every field of the initial request.
    async function observe(node, block, epoch, request, receipt, roles) {
      const { peer, release, version, signer } = node;
      const action = request.terms
        ? { pending: request.terms.intent }
        : { settle: request.opening };
      peer.expect(
        {
          hash: Array.from(hexToBytes(block.hash)),
          timestamp: block.time,
          policy: { version: Array.from(hexToBytes(version)), epoch: Number(epoch) },
        },
        action,
        receipt,
        roles.length,
      );
      const channel = await openR7Observation(
        chain,
        release,
        { ...peer.endpoint, header: block.header, signer },
        request,
      );
      try {
        const work = fixtureWorker(...roles);
        for (const { role, trade } of roles)
          await work({
            role,
            offer: action.pending?.offer ?? action.settle.intent.offer,
            trade,
            forward: channel.forward,
          });
        return { receipt: await channel.receipt(), observer: channel };
      } finally {
        channel.close();
      }
    }

    const nodeA = await enroll(first);
    let checkout;
    let pins;
    let browserSource;
    function observerFixture(node, block, action, receipt) {
      const { peer, version, signer } = node;
      const { terms } = pins;
      const { offer } = terms.intent;
      const roles = action.settle ? ['buyer'] : ['buyer', 'seller'];
      const items = terms.assetIds.map((assetid) => ({
        appid: 730,
        contextid: '2',
        amount: '1',
        assetid,
      }));
      const steps = roles.map((role) => {
        const sent = role === 'buyer';
        const account = sent ? terms.sellerSteamId : terms.buyerSteamId;
        return {
          role,
          offer,
          data: {
            tradeofferid: offer,
            accountid_other: Number(BigInt(account) - 76561197960265728n),
            trade_offer_state: action.settle ? 6 : 2,
            is_our_offer: sent,
            expiration_time: terms.intent.deadline,
            [sent ? 'items_to_receive' : 'items_to_give']: items,
          },
        };
      });
      peer.expect(
        {
          hash: Array.from(hexToBytes(block.hash)),
          timestamp: block.time,
          policy: { version: Array.from(hexToBytes(version)), epoch: 0 },
        },
        action,
        receipt,
        steps.length,
      );
      return {
        source: { ...peer.endpoint, header: block.header, signer },
        prove: fixtureWorker(...steps),
      };
    }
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
      const { order, statement } = restoreOpening(opening, first, orderId);
      assert.equal(await read(escrow, 'hashOrder', order), orderId);
      await assert.rejects(
        sellerSign('versionedQuote', escrow, order, B, first),
        /reviewed release/,
      );
      const signature = await nodeA.sign(block, 0n, statement);
      if (offer === '1002') {
        pins = {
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
          const current = restoreOpening(last, first, orderId);
          return observerFixture(
            nodeA,
            fresh,
            { pending: intent },
            {
              opening: last,
              signature: await nodeA.sign(fresh, 0n, current.statement),
            },
          );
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
      const { receipt, observer } = await observe(
        nodeA,
        block,
        0n,
        { orderId, terms },
        { opening, signature },
        [
          { role: 'buyer', offer },
          { role: 'seller', offer },
        ],
      );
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
    const old = await selectR7Observer(
      chain,
      first,
      { signer: nodeA.signer, header: before.header },
      original,
    );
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
    const staleStatement = keccak256(orderId);
    const staleSig = await nodeA.sign(before, 0n, staleStatement);
    await assert.rejects(old.proof(staleStatement, staleSig), /policy changed/);
    await chain.setNextBlockTimestamp({ timestamp: changed + 12n });
    await chain.mine({ blocks: 1 });
    const check = await anchor(chain);
    await assert.rejects(
      selectR7Observer(chain, first, { signer: nodeA.signer, header: check.header }, original),
      /policy mismatch/,
    );

    async function settle(node, round, funded, block, delivered) {
      const { orderId, opening } = funded;
      const { order } = restoreOpening(opening, node.release, orderId);
      const evidence = {
        offerId: order.offerId.toString(),
        tradeId: delivered ? tradeAlias(opening, verifier, '99') : '0',
        tradeStartedAt: delivered ? Number(changed) : 0,
        requestStartedAt: block.time,
        observedAt: block.time,
        protectionEndsAt: delivered ? block.time : 0,
        outcome: delivered ? 1 : 2,
      };
      const digest = await read(escrow, 'hashEvidence', orderId, evidence);
      const signature = await node.sign(block, round, digest);
      const outcome = delivered ? 'delivered' : 'failed';
      const offer = opening.intent.offer;
      const roles = delivered
        ? [
            { role: 'seller', offer },
            { role: 'seller', offer, trade: '99' },
          ]
        : [{ role: 'buyer', offer }];
      if (offer === '1002') {
        const receipt = { evidence, signature, orderId, outcome, buyerView: true, items: 1 };
        browserSource = async (phase) => {
          assert.equal(phase, 'cancelled');
          return observerFixture(node, block, { settle: opening }, receipt);
        };
        const observer = await selectR7Observer(
          chain,
          node.release,
          { signer: node.signer, header: block.header },
          funded,
        );
        const call = await r7SettlementCall(chain, node.release, funded, receipt, observer);
        await checkout.settle(call);
        await assert.rejects(
          r7SettlementCall(chain, node.release, funded, receipt, observer),
          /not funded/,
        );
        t.diagnostic(
          'Installed R7 extension, two profiles, exact approval, deposit, cancellation proof and finalized refund. Fork only.',
        );
        return;
      }
      const { receipt, observer } = await observe(
        node,
        block,
        round,
        funded,
        { evidence, signature, orderId, outcome },
        roles,
      );
      const call = await r7SettlementCall(chain, node.release, funded, receipt, observer);
      await submit(call);
      await assert.rejects(
        r7SettlementCall(chain, node.release, funded, receipt, observer),
        /not funded/,
      );
    }
    // The live plan reserves a separate machine for refund after deposit finality.
    // That is a new key for the existing version, never a migration.
    await nodeA.retire();
    const replacement = await enroll(first);
    assert.notEqual(replacement.signer, nodeA.signer);
    assert.notEqual(replacement.peer.cert, nodeA.peer.cert);
    const fresh = await anchor(chain);
    await assert.rejects(
      selectR7Observer(chain, first, { signer: nodeA.signer, header: fresh.header }, sibling),
      /Inactive R7 observer/,
    );
    await settle(replacement, 0n, sibling, fresh, false);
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
      if (delivered) await chain.revert({ id: checkpoint });
      await chain.setNextBlockTimestamp({ timestamp: changed + 60n });
      await chain.mine({ blocks: 1 });
      const block = await anchor(chain);
      await settle(nodeB, epoch, original, block, delivered);
      assert.deepEqual(
        await balances(),
        delivered ? [otherAmount, 0n, units] : [otherAmount + units, 0n, 0n],
      );
      t.diagnostic(delivered ? 'Seller paid in full' : 'Buyer refunded in full');
    }
  },
);
