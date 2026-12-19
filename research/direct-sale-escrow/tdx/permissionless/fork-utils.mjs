// Shared by the two checkout rehearsals. Only use disposable accounts on local Anvil.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { getAddress, keccak256, toHex } from 'viem';
import { checkoutGas, circleUSDC } from '../../extension/ethereum.mjs';

// Synthetic ceiling for the disposable chain only. Never used for the live budget.
export const forkFeeCapWei = 3_000_000_000;

export async function anchor(chain) {
  assert.match(chain.transport.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  const block = await chain.getBlock();
  const header = execFileSync(
    'cast',
    ['block', String(block.number), '--raw', '--rpc-url', chain.transport.url],
    { encoding: 'utf8' },
  ).trim();
  assert.equal(keccak256(header), block.hash);
  await chain.mine({ blocks: 1 });
  return { header, hash: block.hash, time: Number(block.timestamp) };
}

export function testProvider(chain, account, finalized, refund) {
  assert.match(chain.transport.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  return {
    async request({ method, params = [] }) {
      if (method === 'eth_getBlockByNumber' && params[0] === 'finalized')
        return chain.request({ method, params: [toHex(finalized), false] });
      if (method === 'eth_accounts' || method === 'eth_requestAccounts') return [account.address];
      if (method === 'eth_signTypedData_v4') {
        assert.equal(getAddress(params[0]), account.address);
        return account.signTypedData(JSON.parse(params[1]));
      }
      if (method === 'eth_sendTransaction') {
        const tx = params[0];
        assert.equal(getAddress(tx.from), account.address);
        assert.equal(tx.value, '0x0');
        assert.equal(tx.chainId, '0x1');
        const gas = BigInt(tx.gas);
        const maxFeePerGas = BigInt(tx.maxFeePerGas);
        const maxPriorityFeePerGas = BigInt(tx.maxPriorityFeePerGas);
        if (refund) {
          assert.equal(tx.data, refund.data);
          assert.equal(tx.to, refund.to);
          assert.equal(gas, checkoutGas.settle);
        } else {
          assert.equal(
            gas,
            getAddress(tx.to) === circleUSDC ? checkoutGas.approve : checkoutGas.fund,
          );
        }
        assert.equal(maxFeePerGas, BigInt(forkFeeCapWei));
        assert.ok(maxPriorityFeePerGas >= 0n && maxPriorityFeePerGas <= maxFeePerGas);
        return chain.sendTransaction({
          account,
          chain: null,
          to: tx.to,
          data: tx.data,
          gas,
          maxFeePerGas,
          maxPriorityFeePerGas,
        });
      }
      return chain.request({ method, params });
    },
  };
}
