import assert from 'node:assert/strict';
import test from 'node:test';
import { checkoutFees, CheckoutError } from '../../extension/infrastructure/checkout-fees.ts';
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

test('wallet uses the median tip and checks the reviewed fee and gas ceilings', async () => {
  const chain = {
    getBlock: async () => ({ baseFeePerGas: 8n }),
    getFeeHistory: async () => ({ reward: [[1n], [200n], [2n], [1n], [3n]] }),
    estimateGas: async () => 75000n,
  };
  const fees = (overrides, cap = 10, step = 'approve') =>
    checkoutFees({ ...chain, ...overrides }, step, {}, cap);
  assert.deepEqual(await fees({}), {
    gas: '0x124f8',
    maxFeePerGas: '0xa',
    maxPriorityFeePerGas: '0x2',
  });
  await assert.rejects(fees({}, 9), CheckoutError);
  await assert.rejects(fees({}, 10, 'missing'), CheckoutError);
  await assert.rejects(fees({ estimateGas: async () => 75001n }), CheckoutError);
  await assert.rejects(fees({ getFeeHistory: async () => ({ reward: [] }) }), CheckoutError);
});
