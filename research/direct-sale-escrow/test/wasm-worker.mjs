// A disposable extension with either a local test root or a fixed public clock query.
import init, { initialize, Prover } from './tlsn/tlsn_wasm.js';
import { channel, steamConfig, headers, proveTrade } from './prover.mjs';

async function prove({ url, offer, trade, root, clock }) {
  await init();
  await initialize({ level: 'Off' }, 2);
  const prover = new Prover(clock ? steamConfig : { ...steamConfig, root_certs: [root] });
  await prover.setup(await channel(url + 'verifier'));
  const steam = await channel(url + 'steam');
  if (!clock)
    return proveTrade(prover, steam, { offer, trade }, 'synthetic-credential-for-loopback-only');
  const reply = await prover.send_request(steam, {
    uri: '/ISteamWebAPIUtil/GetServerInfo/v1/?format=json',
    method: 'GET',
    headers: headers(),
  });
  if (reply.status !== 200) throw Error('Steam server time unavailable');
  const { sent, recv } = prover.transcript();
  await prover.reveal({
    sent: [{ start: 0, end: sent.length }],
    recv: [{ start: 0, end: recv.length }],
    server_identity: true,
  });
  await prover.finish();
  const response = new TextDecoder().decode(Uint8Array.from(recv));
  return JSON.parse(response.split('\r\n\r\n')[1]).servertime;
}

self.onmessage = ({ data }) =>
  prove(data).then(
    (result) => postMessage({ result }),
    () => postMessage({ failure: 'Steam proof failed' }),
  );
