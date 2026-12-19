// The caller must pin the peer certificate first. Only ROFL sessions
// require a client signature. Raw TDX sessions use an empty prefix.
export async function openChannel(socket, intent, authorization, maxReceipt) {
  const chunks = socket.iterator({ destroyOnReturn: false });
  let buf = Buffer.alloc(0);
  async function take(n) {
    while (buf.length < n) {
      const next = await chunks.next();
      if (next.done) throw Error('verifier closed');
      buf = Buffer.concat([buf, next.value]);
    }
    const result = buf.subarray(0, n);
    buf = buf.subarray(n);
    return result;
  }
  const nonce = await take(32);
  const prefix = await authorization(nonce);
  const input = Buffer.from(JSON.stringify(intent));
  if (input.length > 8192) throw Error('request size');
  const length = Buffer.alloc(2);
  length.writeUInt16BE(input.length);
  socket.write(Buffer.concat([prefix, length, input]));
  return {
    close: () => socket.destroy(),
    async forward(ws) {
      const write = (data) => socket.write(data);
      ws.on('message', write);
      try {
        while (true) {
          const index = buf.indexOf(nonce);
          if (index !== -1) {
            if (index) ws.send(buf.subarray(0, index));
            buf = buf.subarray(index + nonce.length);
            return;
          }
          let tail = Math.min(buf.length, nonce.length - 1);
          while (tail && !nonce.subarray(0, tail).equals(buf.subarray(-tail))) tail--;
          if (buf.length > tail) ws.send(buf.subarray(0, buf.length - tail));
          buf = buf.subarray(buf.length - tail);
          const next = await chunks.next();
          if (next.done) throw Error('verification failed');
          buf = Buffer.concat([buf, next.value]);
        }
      } finally {
        ws.off('message', write);
        ws.close();
      }
    },
    async receipt() {
      const n = (await take(4)).readUInt32BE();
      if (n > maxReceipt) throw Error('receipt size');
      return JSON.parse((await take(n)).toString());
    },
  };
}
