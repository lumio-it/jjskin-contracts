import { defineContentScript } from 'wxt/utils/define-content-script';
import { installItemBridge } from '../infrastructure/steam-items.ts';

export default defineContentScript({
  matches: ['https://steamcommunity.com/tradeoffer/*'],
  world: 'MAIN',
  main: installItemBridge,
});
