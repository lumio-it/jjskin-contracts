// Pinned upstream beta.1 build. Copy only the browser runtime and the Steam
// prover into an operator-controlled disposable directory.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

const runtime = {
  'tlsn_wasm.js': 'c1b0ecc6c41e21eb85943ede798a9ded9ce0a60ae721c5f4cc40b0b09e4b5cfb',
  'tlsn_wasm_bg.wasm': 'ad19b39cd7fe46aab9bea178850d97af9398b2e53133ee7589bf019c4e09ea7d',
  'snippets/web-spawn-05868593a72e2d44/js/spawn.js':
    '2da411c3ecb06b2d0f7d8bb6a1f65ab034ff5d414dbe4eda1e90d89d257ba01f',
};

export async function stageProver(directory) {
  for (const [name, digest] of Object.entries(runtime)) {
    const bytes = await readFile(join(process.env.TLSN_WASM_DIR, name));
    assert.equal(
      createHash('sha256').update(bytes).digest('hex'),
      digest,
      'Wrong TLSNotary beta.1 build',
    );
    const file = join(directory, 'tlsn', name);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, bytes);
  }
  await writeFile(
    join(directory, 'prover.mjs'),
    await readFile(new URL('./prover.mjs', import.meta.url)),
  );
}
