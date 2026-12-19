import { defineConfig } from 'wxt';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';
import metadata from './extension/manifest.json';

const root = fileURLToPath(new URL('.', import.meta.url));
const require = createRequire(import.meta.url);

export default defineConfig({
  srcDir: 'extension',
  publicDir: 'extension/public',
  outDir: 'dist',
  outDirTemplate: 'extension{{modeSuffix}}',
  imports: false,
  manifestVersion: 3,
  manifest: metadata,
  vite: () => ({
    resolve: { dedupe: ['viem'] },
    build: { target: 'chrome120', reportCompressedSize: false },
    plugins: [
      {
        name: 'metamask-browser-provider',
        enforce: 'pre',
        // v16 needs the CJS interop path for extension-port-stream plus
        // browser replacements for process and Buffer. Limit them to this SDK.
        resolveId(id) {
          if (id === '@metamask/providers') return '\0metamask-browser-provider';
          return null;
        },
        load(id) {
          if (id !== '\0metamask-browser-provider') return;
          const result = buildSync({
            absWorkingDir: root,
            stdin: {
              contents: "export { createExternalExtensionProvider } from '@metamask/providers'",
              resolveDir: root,
            },
            alias: { '@metamask/providers': require.resolve('@metamask/providers') },
            inject: ['./script/provider-globals.mjs'],
            platform: 'browser',
            bundle: true,
            write: false,
            format: 'esm',
            target: 'chrome120',
            legalComments: 'eof',
          });
          return result.outputFiles[0]?.text;
        },
      },
    ],
  }),
});
