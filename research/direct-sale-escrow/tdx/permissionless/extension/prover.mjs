// Browser-side MPC-TLS for an operator worker. The caller owns both
// channels. Only the authenticated response goes back to the caller.
const host = 'api.steampowered.com';
const encode = (s) => [...new TextEncoder().encode(s)];
const decode = (bytes) => new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes));

export async function channel(url) {
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  const chunks = [];
  let wake;
  ws.onmessage = ({ data }) => {
    chunks.push(new Uint8Array(data));
    wake?.();
  };
  ws.onclose = () => wake?.();
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = () => reject(Error('WebSocket unavailable'));
  });
  return {
    async read() {
      while (!chunks.length && ws.readyState === WebSocket.OPEN) {
        await new Promise((resolve) => {
          wake = resolve;
        });
      }
      return chunks.shift() ?? null;
    },
    unread(bytes) {
      chunks.unshift(bytes.slice());
      wake?.();
    },
    async write(bytes) {
      if (ws.readyState !== WebSocket.OPEN) throw Error('Channel closed');
      ws.send(bytes.slice());
    },
    async close() {
      ws.close();
    },
  };
}

// The two limits also apply inside steam_tls.rs.
export const steamConfig = Object.freeze({
  server_name: host,
  mode: 'Mpc',
  network: 'Latency',
  max_sent_data: 2048,
  max_sent_records: 4,
  max_recv_data: 8192,
  max_recv_records_online: 6,
});

export function headers() {
  return new Map([
    ['host', encode(host)],
    ['accept-encoding', encode('identity')],
    ['connection', encode('close')],
  ]);
}

export async function proveTrade(prover, steam, { offer, trade }, token) {
  const id = trade ?? offer;
  if (
    (offer !== undefined) === (trade !== undefined) ||
    typeof id !== 'string' ||
    !/^[1-9][0-9]{0,19}$/.test(id) ||
    BigInt(id) > 0xffff_ffff_ffff_ffffn
  )
    throw Error('Invalid Steam query');
  if (typeof token !== 'string' || !/^[a-zA-Z0-9._-]{31,}$/.test(token))
    throw Error('Invalid Steam authorization');
  const path = trade
    ? '/IEconService/GetTradeStatus/v1/?format=json&get_descriptions=0&tradeid=' + trade
    : '/IEconService/GetTradeOffer/v1/?format=json&get_descriptions=0&tradeofferid=' + offer;
  const prefix = path + '&access_token=';
  const reply = await prover.send_request(steam, {
    uri: prefix + token,
    method: 'GET',
    headers: headers(),
  });
  if (reply.status !== 200) throw Error('HTTPS response');
  const { sent, recv } = prover.transcript();
  const request = decode(sent);
  const start = 4 + prefix.length;
  const end = start + token.length;
  const response = decode(recv);
  if (
    !request.startsWith('GET ' + prefix + token + ' HTTP/1.1\r\n') ||
    request.indexOf(token) !== start ||
    request.lastIndexOf(token) !== start ||
    response.includes(token)
  )
    throw Error('Disclosure');
  const split = response.indexOf('\r\n\r\n');
  if (split < 0) throw Error('Invalid Steam response');
  const data = JSON.parse(response.slice(split + 4)).response;
  if (
    trade
      ? data?.trades?.length !== 1 || data.trades[0]?.tradeid !== trade
      : data?.offer?.tradeofferid !== offer
  )
    throw Error('Wrong Steam response');
  await prover.reveal({
    sent: [
      { start: 0, end: start },
      { start: end, end: sent.length },
    ],
    recv: [{ start: 0, end: recv.length }],
    server_identity: true,
  });
  await prover.finish();
  return data;
}
