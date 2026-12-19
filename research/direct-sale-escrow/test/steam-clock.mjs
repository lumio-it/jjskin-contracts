// Optional network check. The only Steam request is the public server clock.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { connect } from 'node:net';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { testBinary } from './fork-observer.mjs';
import { wasmProver } from './wasm-prover.mjs';

test(
  'Chromium and the Observer authenticate Steam server time without an account',
  { timeout: 120000 },
  async (t) => {
    assert.ok(process.env.TLSN_WASM_DIR, 'Provide the beta.1 WASM directory');
    const read = await wasmProver(t);
    const child = spawn(
      testBinary(),
      ['--ignored', '--exact', 'fork_tests::steam_clock', '--nocapture'],
      {
        env: {},
        stdio: ['ignore', 'pipe', 'inherit'],
      },
    );
    t.after(() => child.kill());
    const exit = once(child, 'exit');
    const lines = createInterface({ input: child.stdout });
    let browserTime;
    let verifiedTime;
    for await (const line of lines) {
      if (!line.startsWith('{')) continue;
      const { port, time } = JSON.parse(line);
      if (time) verifiedTime = time;
      if (!port) continue;
      browserTime = await read({ clock: true }, undefined, async (ws) => {
        const conn = connect({ host: '127.0.0.1', port, noDelay: true });
        ws.on('message', (data) => conn.write(data));
        ws.on('close', () => conn.destroy());
        conn.on('data', (data) => ws.send(data));
        await once(conn, 'close');
        ws.close();
      });
    }
    assert.equal((await exit)[0], 0);
    assert.ok(Number.isSafeInteger(verifiedTime));
    assert.equal(browserTime, verifiedTime);
    t.diagnostic('Authenticated Steam time ' + new Date(verifiedTime * 1000).toISOString());
  },
);
