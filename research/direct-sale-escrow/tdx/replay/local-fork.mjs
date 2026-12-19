// Only the upstream snapshot comes from a public RPC. Every write is local.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { createTestClient, http, publicActions, walletActions } from 'viem';
export async function localFork(t) {
  const { STEAM_TEST_ETH_RPC: rpc, STEAM_TEST_ETH_BLOCK: block } = process.env;
  assert.ok(rpc && /^[1-9]\d*$/.test(block), 'Set STEAM_TEST_ETH_RPC and STEAM_TEST_ETH_BLOCK');
  const server = spawn(
    'anvil',
    [
      '--host',
      '127.0.0.1',
      '--port',
      '0',
      '--mnemonic-random',
      '--fork-url',
      rpc,
      '--fork-block-number',
      block,
      '--hardfork',
      'cancun',
    ],
    { stdio: ['ignore', 'pipe', 'ignore'] },
  );
  t.after(() => server.kill());
  const lines = createInterface({ input: server.stdout });
  for await (const line of lines) {
    const match = line.match(/^Listening on (127\.0\.0\.1:\d+)$/);
    if (!match) continue;
    server.stdout.resume();
    const chain = createTestClient({
      mode: 'anvil',
      transport: http('http://' + match[1], { timeout: 30_000, retryCount: 0 }),
      cacheTime: 0,
      pollingInterval: 50,
    })
      .extend(publicActions)
      .extend(walletActions);
    assert.equal(await chain.getChainId(), 1);
    assert.equal(await chain.getBlockNumber(), BigInt(block));
    return chain;
  }
  assert.fail('Anvil could not start the pinned fork');
}

export async function mined(chain, transaction) {
  const receipt = await chain.waitForTransactionReceipt({ hash: await transaction });
  assert.equal(receipt.status, 'success');
  return receipt;
}
