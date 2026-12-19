import assert from 'node:assert/strict';
import test from 'node:test';
import { waitForObservation } from './extension/receipt.ts';
import { checkWalletBuild, stageFork } from './extension/stage.mjs';

test('the wallet build resolves the real MetaMask SDK', checkWalletBuild);

test('a checkout rehearsal requires an isolated local fork', async () => {
  await assert.rejects(stageFork('.', { mode: 'mainnet' }, {}), /fork/);
  const chain = { transport: { url: 'https://rpc.invalid' } };
  await assert.rejects(stageFork('.', { mode: 'fork' }, { chain }), /Local fork required/);
});

test('a fresh Steam receipt waits for chain time and an implausible clock gap stops checkout', async () => {
  const heads = [100n, 112n];
  const chain = {
    getBlock: async ({ blockTag }) => {
      assert.equal(blockTag, 'latest');
      assert.ok(heads.length);
      return { timestamp: heads.shift() };
    },
  };
  await waitForObservation(chain, 110n);
  assert.equal(heads.length, 0);
  heads.push(112n);
  await assert.rejects(waitForObservation(chain, 300n), /Ethereum time/);
});
