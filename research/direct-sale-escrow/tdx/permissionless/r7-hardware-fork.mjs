// Historical registration rehearsal only. The public RPC supplies an immutable
// snapshot. No signing key or live sending transport is accepted.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { encodeFunctionData, encodeDeployData, getAddress, keccak256, sha256 } from 'viem';
import { circleUSDC } from '../../extension/domain/ethereum.ts';
import { verifierVersion } from '../../extension/infrastructure/verifier-policy.ts';
import { localFork, mined } from '../replay/local-fork.mjs';
import { guest } from './guest-id.ts';
import { checkedDeployment, r7RegistrationCall } from './r7-client.ts';

const json = (file) => JSON.parse(readFileSync(file, 'utf8'));
const profile = json(new URL('./boot/r7.json', import.meta.url));
const artifact = (file, name) =>
  json(join(process.env.FOUNDRY_OUT ?? 'out', file + '.sol', name + '.json'));
const pinned = (file, name) => {
  const code = artifact(file, name);
  assert.equal(keccak256(code.bytecode.object), profile.creationCode[name]);
  return code;
};
const sale = pinned('R7SteamTradeEscrow', 'R7SteamTradeEscrow');
const registryBuild = pinned('VerifierRegistry', 'EthereumVerifierRegistry');
const { abi } = registryBuild;

test(
  'Two independent R7 hardware receipts, one Ethereum fork, no verifier stubs',
  { timeout: 180000 },
  async (t) => {
    const { first, second, registry } = json(
      new URL('../evidence/r7-registration.json', import.meta.url),
    );
    assert.equal(profile.status, 'attested');
    assert.equal(profile.guestId, guest);
    assert.equal(verifierVersion(profile), profile.version);
    assert.ok(first.number < second.number && first.timestamp < second.timestamp);
    assert.notEqual(first.signer, second.signer);
    assert.notEqual(first.cert, second.cert);
    process.env.STEAM_TEST_ETH_BLOCK = String(second.number);
    const chain = await localFork(t);
    assert.match(chain.transport.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    const [account] = await chain.getAddresses();
    for (const boot of [first, second]) {
      const block = await chain.getBlock({ blockNumber: BigInt(boot.number) });
      assert.equal(block.hash, boot.hash);
      assert.equal(block.hash, keccak256(boot.header));
      assert.equal(block.timestamp, BigInt(boot.timestamp));
    }
    // Base time on the second anchor, so the historical signatures can be replayed.
    let time = BigInt(second.timestamp);
    const send = async (call, gas) => {
      time += 12n;
      await chain.setNextBlockTimestamp({ timestamp: time });
      return mined(chain, chain.sendTransaction({ account, chain: null, gas, ...call }));
    };
    // Deploy the exact release first, including the registry constructor's
    // checks on the RISC Zero verifier. The historical journals bind a specific
    // registry address. Copy only its runtime into that empty slot on Anvil.
    const created = await send({ data: sale.bytecode.object }, 7_000_000n);
    const installed = await chain.readContract({
      address: created.contractAddress,
      abi: sale.abi,
      functionName: 'steamVerifier',
    });
    const runtime = await chain.getCode({ address: installed });
    assert.ok(runtime && runtime !== '0x');
    assert.equal(await chain.getCode({ address: registry }), undefined);
    await chain.setCode({ address: registry, bytecode: runtime });
    // Use the ordinary escrow logic with an injectable registry for this replay.
    const harness = artifact('R7.t', 'Sale7Harness');
    const data = encodeDeployData({
      abi: harness.abi,
      bytecode: harness.bytecode.object,
      args: [circleUSDC, registry],
    });
    const escrow = getAddress((await send({ data }, 5_000_000n)).contractAddress);
    const code = async (address) => keccak256(await chain.getCode({ address }));
    const release = {
      escrow,
      registry,
      guestId: guest,
      workload: profile.workload,
      escrowCodeHash: await code(escrow),
      registryCodeHash: await code(registry),
    };
    const version = verifierVersion(release);
    const published = await send(
      {
        to: registry,
        data: encodeFunctionData({ abi, functionName: 'publish', args: [guest, release.workload] }),
      },
      250_000n,
    );
    const snapshot = await chain.getBlock({ blockNumber: published.blockNumber });
    assert.equal(await checkedDeployment(chain, release, snapshot), version);
    await assert.rejects(
      checkedDeployment(chain, { ...release, escrowCodeHash: release.registryCodeHash }, snapshot),
      /deployment mismatch/,
    );
    const read = (functionName, signer) =>
      chain.readContract({ address: registry, abi, functionName, args: [version, signer] });
    for (const boot of [first, second]) {
      const { signer, cert } = boot;
      assert.equal(sha256(boot.journal), boot.journalHash);
      const call = await r7RegistrationCall(chain, release, boot);
      const receipt = await send(call, 750_000n);
      assert.deepEqual(await read('observers', signer), [
        cert,
        time,
        BigInt(boot.timestamp) + 3600n,
      ]);
      assert.equal(await read('active', signer), true);
      t.diagnostic('Anchor ' + boot.number + ' registered on fork, gas ' + receipt.gasUsed);
      await assert.rejects(chain.call(call), /revert/i);
    }
    await chain.setNextBlockTimestamp({ timestamp: BigInt(first.timestamp) + 3600n });
    await chain.mine({ blocks: 1 });
    assert.equal(await read('active', first.signer), false);
    assert.equal(await read('active', second.signer), true);
    t.diagnostic('First key expired. Its replacement is still active under the same version.');
  },
);
