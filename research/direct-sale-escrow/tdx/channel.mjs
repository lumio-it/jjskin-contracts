// R7 beta framing. Legacy Observers use a random marker and cannot be paired
// with this relay. Never send the order to an incompatible endpoint.
const preamble = Buffer.from('R7TLSN01');
const maxFrame = 16384;
const maxReceipt = 8192;

export async function openChannel(socket, intent) {
  const chunks = socket.iterator({ destroyOnReturn: false });
  let buf = Buffer.alloc(0);
  async function take(n) {
    while (buf.length < n) {
      const next = await chunks.next();
      if (next.done) throw Error('Observer closed');
      buf = Buffer.concat([buf, next.value]);
    }
    const value = buf.subarray(0, n);
    buf = buf.subarray(n);
    return value;
  }
  if (!(await take(preamble.length)).equals(preamble)) throw Error('Wrong Observer protocol');
  const input = Buffer.from(JSON.stringify(intent));
  if (input.length > 8192) throw Error('Request size');
  const length = Buffer.alloc(2);
  length.writeUInt16BE(input.length);
  socket.write(Buffer.concat([length, input]));
  return {
    close: () => socket.destroy(),
    async forward(worker) {
      const write = (data) => socket.write(data);
      worker.on('message', write);
      try {
        for (;;) {
          const size = (await take(2)).readUInt16BE();
          if (size === 0) return;
          if (size > maxFrame) throw Error('Observer frame size');
          worker.send(await take(size));
        }
      } finally {
        worker.off('message', write);
        worker.close();
      }
    },
    async receipt() {
      const size = (await take(4)).readUInt32BE();
      if (!size || size > maxReceipt) throw Error('Receipt size');
      return JSON.parse((await take(size)).toString());
    },
  };
}
