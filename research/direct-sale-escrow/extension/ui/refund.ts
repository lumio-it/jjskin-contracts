import { getAddress } from 'viem';
import { reviewRefund } from '../../tdx/replay/refund.mjs';
import { ethereumDeployment, pinnedReceipt } from '../domain/ethereum.ts';
import { savedRecovery } from '../infrastructure/recovery.ts';
import { connectAccount, createProvider } from '../infrastructure/provider.ts';
import { action, publicReceiptView, status, stop } from './checkout-view.ts';
import { readPaymentReceipt } from '../../tdx/replay/seller-payment.mjs';

export async function refundPage(digest: string) {
  const pins = ethereumDeployment;
  const recovery = await savedRecovery(digest);
  if (!recovery || pins?.kind !== 'tdx' || !pinnedReceipt(digest))
    return stop('Missing private order.');
  const opening: unknown = JSON.parse(recovery);
  const render = publicReceiptView(digest, pins.escrow);
  const link = document.createElement('a');
  link.href = '#receipt/' + digest;
  link.textContent = 'View receipt';
  document.querySelector('main')?.append(link);
  document.title = 'Review refund · JJSKIN';
  document.querySelector('h1')!.textContent = 'Review refund';
  const file = document.createElement('input');
  file.type = 'file';
  file.accept = '.json';
  file.setAttribute('aria-label', 'Steam cancellation proof');
  status.before(file);
  status.textContent = 'Choose the TDX proof for this cancelled Steam offer.';
  action.textContent = 'Verify cancellation';
  action.disabled = true;
  file.onchange = () => {
    action.disabled = !file.files?.length;
  };
  action.onclick = async (event) => {
    if (!event.isTrusted || action.disabled) return;
    action.disabled = true;
    file.disabled = true;
    try {
      const selected = file.files?.[0];
      if (!selected || selected.size > 16384) throw Error();
      const packet: unknown = JSON.parse(await selected.text());
      const provider = await createProvider();
      const verify = () => reviewRefund(provider, digest, opening, packet);
      const request = await verify();
      const receipt = await readPaymentReceipt(provider, digest);
      if (receipt.stage !== 'funded') throw Error();
      render(receipt);
      status.textContent = `The escrow will return ${receipt.amount} USDC to the buyer. Review the network fee in MetaMask.`;
      action.textContent = `Refund ${receipt.amount} USDC to buyer`;
      action.disabled = false;
      action.onclick = async (click) => {
        if (!click.isTrusted || action.disabled) return;
        action.disabled = true;
        const key = 'refund:' + digest;
        try {
          await navigator.locks.request(key, { ifAvailable: true }, async (lock) => {
            if (!lock || (await chrome.storage.session.get(key))[key]) throw Error();
            if ((await connectAccount(provider, Error())) !== request.from) throw Error();
            const tx = await verify();
            const accounts = await provider.request({ method: 'eth_accounts' });
            if (
              !Array.isArray(accounts) ||
              getAddress(accounts[0]) !== tx.from ||
              tx.data !== request.data ||
              (await provider.request({ method: 'eth_chainId' })) !== '0x1'
            )
              throw Error();
            const hash = await provider.request({ method: 'eth_sendTransaction', params: [tx] });
            if (typeof hash !== 'string' || !/^0x[\da-f]{64}$/i.test(hash)) throw Error();
            await chrome.storage.session.set({ [key]: hash });
            stop('Refund submitted. Check the receipt for the finalized transfer.');
          });
        } catch {
          stop('Check buyer wallet activity and the receipt before retrying. No automatic retry.');
        }
      };
    } catch {
      stop(
        'Unable to verify a refund. Check the finalized deposit and get fresh cancellation proof.',
      );
    }
  };
}
