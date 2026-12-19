import type { StreamProvider } from '@metamask/providers';
import { getAddress } from 'viem';

export async function connectAccount(source: StreamProvider, unavailable: Error) {
  let rejectConnection: (error: Error) => void;
  const failure = new Promise<never>((_, reject) => {
    rejectConnection = reject;
  });
  const disconnect = () => rejectConnection(unavailable);
  source.once('disconnect', disconnect);
  const timer = setTimeout(disconnect, 60_000);
  try {
    const accounts = await Promise.race([
      source.request({ method: 'eth_requestAccounts' }),
      failure,
    ]);
    if (!Array.isArray(accounts) || typeof accounts[0] !== 'string') throw unavailable;
    return getAddress(accounts[0]);
  } finally {
    clearTimeout(timer);
    source.removeListener?.('disconnect', disconnect);
  }
}

// Defer the SDK until a user explicitly opens the wallet.
export async function createProvider() {
  const { createExternalExtensionProvider } = await import('@metamask/providers');
  return createExternalExtensionProvider();
}
