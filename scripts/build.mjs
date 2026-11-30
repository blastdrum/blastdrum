import { execFileSync } from 'node:child_process';
import { chmodSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const pkgRoot = resolve(__dirname, '..');
const distDir = resolve(pkgRoot, 'dist');

// Clean previous build artifacts
rmSync(distDir, { recursive: true, force: true });

// 1. Emit TypeScript declaration files (.d.ts) excluding tests
execFileSync('npx', ['tsc', '-p', 'tsconfig.build.json', '--emitDeclarationOnly'], {
  cwd: pkgRoot,
  stdio: 'inherit',
});

const cjsRequireShim = [
  "import { createRequire as __blastdrumCreateRequire } from 'node:module';",
  'const require = __blastdrumCreateRequire(import.meta.url);',
].join('\n');

// 2. Bundle single-file standalone zero-dependency CLI (dist/cli.mjs)
await esbuild.build({
  entryPoints: [resolve(pkgRoot, 'src', 'cli.ts')],
  outfile: resolve(distDir, 'cli.mjs'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node22',
  sourcemap: false,
  minify: false,
  banner: {
    js: `#!/usr/bin/env node\n${cjsRequireShim}`,
  },
  logLevel: 'info',
});

chmodSync(resolve(distDir, 'cli.mjs'), 0o755);

// 3. Bundle single-file standalone ESM library entrypoint (dist/index.mjs)
await esbuild.build({
  entryPoints: [resolve(pkgRoot, 'src', 'index.ts')],
  outfile: resolve(distDir, 'index.mjs'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node22',
  sourcemap: false,
  minify: false,
  banner: {
    js: cjsRequireShim,
  },
  logLevel: 'info',
});
