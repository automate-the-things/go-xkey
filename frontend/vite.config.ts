import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import type { Plugin } from 'vite';
import path from 'path';
import { existsSync, readFileSync } from 'fs';

const NOTICES = 'THIRD-PARTY-NOTICES.md';

/** Returns the name and version of the package that holds file. */
function packageOf(file: string): string | null {
  let dir = path.dirname(file);
  while (dir.includes(`${path.sep}node_modules${path.sep}`)) {
    const manifest = path.join(dir, 'package.json');
    if (existsSync(manifest)) {
      const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
      if (pkg.name && pkg.version) return `${pkg.name} - ${pkg.version}`;
    }
    dir = path.dirname(dir);
  }
  return null;
}

/**
 * Returns the native filesystem path of the module id when it names a file
 * inside node_modules, or null. Vite reports ids with forward slashes on
 * every platform, so the id is normalised to the platform's separator before
 * it is matched; packageOf then walks the same native path.
 */
export function dependencyFile(id: string, p: path.PlatformPath = path): string | null {
  const file = p.normalize(id.split('?')[0]);
  return file.includes(`${p.sep}node_modules${p.sep}`) ? file : null;
}

/** Returns the text of every block comment in source that credits a copyright holder or names a license. */
function copyrightHeaders(source: string): string[] {
  return (source.match(/\/\*[\s\S]*?\*\//g) ?? [])
    .filter((comment) => /copyright|@license/i.test(comment))
    .map((comment) =>
      comment
        .split('\n')
        .map((line) => line.replace(/^\s*\/?\*+\/?-*\s?/, '').replace(/-*\*+\/\s*$/, '').trimEnd())
        .filter((line) => line !== '')
        .join('\n'),
    );
}

/**
 * The minifier strips the copyright headers of the bundled source files,
 * and the package license text does not always repeat them (xterm.js
 * credits Fabrice Bellard only in its asset header). This appends every
 * bundled dependency file's copyright header to the notices, one section
 * per package.
 */
function sourceCopyrightHeaders(): Plugin {
  return {
    name: 'source-copyright-headers',
    apply: 'build',
    generateBundle: {
      order: 'post',
      handler(_options, bundle) {
        const byPackage = new Map<string, Set<string>>();
        for (const output of Object.values(bundle)) {
          if (output.type !== 'chunk') continue;
          for (const id of output.moduleIds) {
            const file = dependencyFile(id);
            if (!file || !existsSync(file)) continue;
            const pkg = packageOf(file);
            const headers = copyrightHeaders(readFileSync(file, 'utf8'));
            if (!pkg || headers.length === 0) continue;
            const seen = byPackage.get(pkg) ?? new Set<string>();
            headers.forEach((h) => seen.add(h));
            byPackage.set(pkg, seen);
          }
        }
        const notices = bundle[NOTICES];
        if (!notices || notices.type !== 'asset') {
          this.error(`${NOTICES} is not in the bundle: the license notices must be emitted first`);
        }
        let section = '\n## Source file copyright headers\n\n' +
          'The minifier removes these headers from the bundled source files; they are reproduced here.\n';
        for (const pkg of [...byPackage.keys()].sort()) {
          section += `\n### ${pkg}\n`;
          for (const header of byPackage.get(pkg)!) {
            section += `\n\`\`\`text\n${header}\n\`\`\`\n`;
          }
        }
        const source = typeof notices.source === 'string' ? notices.source : new TextDecoder().decode(notices.source);
        notices.source = source.trimEnd() + '\n' + section;
      },
    },
  };
}

export default defineConfig({
  plugins: [svelte(), sourceCopyrightHeaders()],
  resolve: {
    alias: {
      '$lib': path.resolve('./src/lib'),
      // The console subpath must precede the bare package alias: Vite string
      // aliases match by prefix, so '@go-xkms/sdk' would otherwise swallow it.
      '@go-xkms/sdk/ssh-console': path.resolve('../../sdk/ts/src/ssh-console.ts'),
      '@go-xkms/sdk': path.resolve('../../sdk/ts/src/index.ts'),
      // Pin @go-xkms/sdk's bare xterm imports to this app's copy so only one
      // Terminal implementation ships (sdk/ts is aliased to raw source above,
      // so its own node_modules copy would otherwise resolve independently).
      '@xterm/xterm': path.resolve('./node_modules/@xterm/xterm'),
      '@xterm/addon-fit': path.resolve('./node_modules/@xterm/addon-fit'),
    },
    dedupe: ['@xterm/xterm', '@xterm/addon-fit'],
  },
  build: {
    outDir: 'dist',
    chunkSizeWarningLimit: 1600,
    // The minifier drops the bundled packages' license comments (xterm.js
    // asks that its copyright and permission notice ship with every copy),
    // so emit every bundled dependency's license text into dist, where the
    // Wails binary embeds it.
    license: { fileName: NOTICES },
  },
});
