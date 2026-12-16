import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@hugo-pass/shared-types': path.resolve(rootDir, 'packages/shared-types/src/index.ts'),
      '@hugo-pass/crypto-core': path.resolve(rootDir, 'packages/crypto-core/src/index.ts'),
      '@hugo-pass/vault-client': path.resolve(rootDir, 'packages/vault-client/src/index.ts'),
    },
  },
  test: {
    globals: false,
    environment: 'node',
    include: ['packages/*/tests/**/*.test.ts', 'apps/*/tests/**/*.test.ts'],
  },
});
