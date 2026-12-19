// Operator-side bridge to existing MPC-TLS workers. The peer name is only
// for routing. The chain-verified ephemeral DER pin authenticates the peer.
import { once } from 'node:events';
import { connect } from 'node:tls';
import { createHash } from 'node:crypto';
import { openChannel } from '../channel.mjs';
import { actionSchema, selectObserver } from './client.ts';
import { selectR7Observer } from './r7-client.ts';

export async function openObservation(chain, deployment, endpoint, header, action) {
  const checked = actionSchema.parse(action);
  const observer = await selectObserver(chain, deployment, endpoint.signer, header);
  return openPinnedChannel(endpoint, checked, observer);
}

export async function openR7Observation(chain, release, endpoint, request) {
  const observer = await selectR7Observer(chain, release, endpoint, request);
  const channel = await openPinnedChannel(endpoint, observer.action, observer);
  return { ...channel, version: observer.version, orderId: observer.orderId };
}

async function openPinnedChannel(endpoint, checked, observer) {
  const socket = connect({
    host: endpoint.host,
    port: endpoint.port ?? 8443,
    servername: 'offer.invalid',
    minVersion: 'TLSv1.3',
    // The TD generates a self-signed certificate at boot. No application
    // bytes can be written until its DER hash matches the on-chain entry.
    rejectUnauthorized: false,
  });
  try {
    socket.setTimeout(90_000, () => socket.destroy(Error('Observer timed out')));
    socket.setNoDelay(true);
    await once(socket, 'secureConnect');
    const digest = createHash('sha256').update(socket.getPeerCertificate().raw).digest('hex');
    if ('0x' + digest !== observer.certificateSha256) throw Error('Observer certificate mismatch');
    const stream = await openChannel(
      socket,
      { anchor: observer.anchor, action: checked },
      () => Buffer.alloc(0),
      8192,
    );
    return {
      ...stream,
      proof: observer.proof,
      timestamp: observer.anchor.timestamp,
      certificateSha256: observer.certificateSha256,
    };
  } catch (error) {
    socket.destroy();
    throw error;
  }
}
