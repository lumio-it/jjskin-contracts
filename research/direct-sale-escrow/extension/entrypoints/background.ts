import { defineBackground } from 'wxt/utils/define-background';
import { registerWorker } from '../infrastructure/background.ts';

export default defineBackground({ type: 'module', main: registerWorker });
