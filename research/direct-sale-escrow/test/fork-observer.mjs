// Only synthetic Steam data is supplied to the test origin. The Rust Observer
// receives the same framed request and TLSNotary messages as a real node.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { connect } from 'node:net';
import { createInterface } from 'node:readline';
import { getAddress } from 'viem';

export function testBinary() {
  const output = execFileSync(
    'cargo',
    [
      '+1.95.0',
      'test',
      '--locked',
      '--no-run',
      '--message-format=json',
      '--manifest-path',
      'tdx/permissionless/observer/Cargo.toml',
    ],
    { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 },
  );
  const executable = output
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line))
    .find((item) => item.target?.name === 'tdx-steam-observer' && item.profile.test)?.executable;
  assert.ok(executable);
  return executable;
}

let executable;

export async function forkObserver(t, registry, browserProver) {
  const host = '127.0.0.1';
  const child = spawn(
    (executable ??= testBinary()),
    ['--ignored', '--exact', 'fork_tests::serve', '--nocapture'],
    {
      env: { FORK_REGISTRY: registry },
      stdio: ['ignore', 'pipe', 'inherit'],
    },
  );
  child.on('exit', (code, signal) => {
    if (!child.killed) t.diagnostic('Rust fixture stopped early ' + (signal ?? code));
  });
  t.after(() => child.kill());
  const stream = createInterface({ input: child.stdout });
  for await (const line of stream) {
    if (!line.startsWith('{')) continue;
    const { port, proverPort, signer, cert, retirement, steamPort, root } = JSON.parse(line);
    let reads = 0;
    async function prove(body, forward) {
      if (browserProver) {
        const result = await browserProver({ steamPort, root }, body, forward);
        reads++;
        return result;
      }
      const bytes = Buffer.from(JSON.stringify({ response: body }));
      const length = Buffer.alloc(2);
      length.writeUInt16BE(bytes.length);
      const socket = connect({ host, port: proverPort, noDelay: true, allowHalfOpen: true });
      socket.setTimeout(45_000, () => socket.destroy(Error('Prover timed out')));
      try {
        await once(socket, 'connect');
        const done = once(socket, 'end');
        const worker = {
          on: (_, fn) => socket.on('data', fn),
          off: (_, fn) => socket.off('data', fn),
          send: (data) => socket.write(data),
          close: () => socket.end(),
        };
        const relayed = forward(worker);
        socket.write(Buffer.concat([length, bytes]));
        // Wait for both the last Observer frame and the prover to finish.
        await Promise.all([relayed, done]);
        reads++;
        return body;
      } finally {
        socket.destroy();
      }
    }
    t.after(() => t.diagnostic('TLSNotary reads for one Rust Observer: ' + reads));
    return { endpoint: { host, port }, cert, signer: getAddress(signer), retirement, prove };
  }
  assert.fail('Rust Observer failed to start');
}

function offerView(terms, buyer, state) {
  const partner = buyer ? terms.sellerSteamId : terms.buyerSteamId;
  return {
    tradeofferid: terms.intent.offer,
    accountid_other: Number(BigInt(partner) - 76561197960265728n),
    trade_offer_state: state,
    is_our_offer: buyer,
    expiration_time: terms.intent.deadline,
    [buyer ? 'items_to_receive' : 'items_to_give']: terms.assetIds.map((assetid) => ({
      appid: 730,
      contextid: '2',
      amount: '1',
      assetid,
    })),
  };
}

export function checkoutSource(node, block, terms, cancelled) {
  const { peer, signer } = node;
  const roles = cancelled ? ['buyer'] : ['buyer', 'seller'];
  return {
    source: { ...peer.endpoint, header: block.header, signer },
    async prove({ role, offer, forward }) {
      assert.equal(role, roles.shift());
      assert.equal(offer, terms.intent.offer);
      const view = offerView(terms, role === 'buyer', cancelled ? 6 : 2);
      const result = await peer.prove({ offer: view }, forward);
      return result.offer;
    },
  };
}

export function steamResponses(request, delivery) {
  if (request.terms)
    return [true, false].map((buyer) => ({ offer: offerView(request.terms, buyer, 2) }));
  const { opening } = request;
  if (!delivery) return [{ offer: offerView(opening, true, 6) }];
  const offer = offerView(opening, false, 3);
  const tradeid = '99';
  const record = {
    tradeid,
    steamid_other: opening.buyerSteamId,
    status: 3,
    time_init: delivery.init,
    time_settlement: delivery.end,
    assets_given: offer.items_to_give,
  };
  return [{ offer: { ...offer, tradeid, settlement_date: delivery.end } }, { trades: [record] }];
}
