import { defineContentScript } from 'wxt/utils/define-content-script';
import { installSteamHints } from '../ui/steam-page.ts';
import '../fonts.css';
import '../marketplace.css';
import '../inline.css';
import '../review.css';

export default defineContentScript({
  matches: [
    'https://steamcommunity.com/tradeoffer/*',
    'https://steamcommunity.com/my/tradeoffers*',
    'https://steamcommunity.com/profiles/*/tradeoffers*',
    'https://steamcommunity.com/id/*/tradeoffers*',
  ],
  main(ctx) {
    ctx.onInvalidated(installSteamHints());
  },
});
