import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';
import { secretBindings } from './test/hubs.js';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.jsonc' },
      miniflare: { bindings: secretBindings() },
    }),
  ],
  test: {
    include: ['test/**/*.test.js'],
    testTimeout: 30_000,
  },
});
