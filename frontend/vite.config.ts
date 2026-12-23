import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import type { Plugin } from 'vite';
import type { AcceptedPlugin, Plugin as PostcssPlugin } from 'postcss';
import path from 'path';
import { pathToFileURL } from 'url';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs';

const NOTICES = 'THIRD-PARTY-NOTICES.md';

/**
 * Where the production build records the stylesheets it read, relative to
 * the frontend directory, for scripts/licence-inventory.sh. It lies outside
 * dist, so it never ships, and inside node_modules, which git does not
 * track and npm ci empties.
 */
const STYLESHEET_RECORD = 'node_modules/.cache/xkey-licence/stylesheets.txt';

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

/**
 * Returns the stylesheet files among the module ids, relative to root with
 * forward slashes, each once and sorted: the lines of STYLESHEET_RECORD.
 */
export function stylesheetPaths(root: string, ids: Iterable<string>, p: path.PlatformPath = path): string[] {
  const paths = new Set<string>();
  for (const id of ids) {
    const file = p.normalize(id.split('?')[0]);
    if (!file.endsWith('.css')) continue;
    paths.add(p.relative(p.normalize(root), file).split(p.sep).join('/'));
  }
  return [...paths].sort();
}

/**
 * Records every stylesheet the production build reads: each one PostCSS
 * processes, and each one it inlines into another (an @import of a
 * package's stylesheet, and that stylesheet's own imports). Tailwind's
 * stylesheet reaches the bundle this way, and the license notices do not
 * name it, so the licence inventory reads this record. The PostCSS plugin
 * collects, and the Vite plugin writes the record once the bundle is out,
 * leaving out the virtual ids the Svelte preprocessor gives component styles.
 */
function stylesheetRecord(): { postcss: PostcssPlugin; vite: Plugin } {
  const read = new Set<string>();
  let root = process.cwd();
  return {
    postcss: {
      postcssPlugin: 'xkey-stylesheet-record',
      OnceExit(css, { result }) {
        if (css.source?.input.file) read.add(css.source.input.file);
        for (const message of result.messages) {
          if (message.type === 'dependency' && typeof message.file === 'string') read.add(message.file);
        }
      },
    },
    vite: {
      name: 'xkey-stylesheet-record',
      apply: 'build',
      configResolved(config) {
        root = config.root;
      },
      buildStart() {
        read.clear();
        rmSync(path.join(root, STYLESHEET_RECORD), { force: true });
      },
      writeBundle() {
        const record = path.join(root, STYLESHEET_RECORD);
        mkdirSync(path.dirname(record), { recursive: true });
        writeFileSync(record, stylesheetPaths(root, [...read].filter((file) => existsSync(file))).map((line) => `${line}\n`).join(''));
      },
    },
  };
}

/**
 * Returns the PostCSS plugins postcss.config.js names, then last. An inline
 * css.postcss replaces postcss.config.js, so its plugins are loaded here.
 */
async function postcssPlugins(last: PostcssPlugin): Promise<AcceptedPlugin[]> {
  const config = (await import(pathToFileURL(path.resolve('./postcss.config.js')).href)).default;
  const plugins: AcceptedPlugin[] = [];
  for (const [name, options] of Object.entries(config.plugins ?? {})) {
    if (options === false) continue;
    const mod = await import(name);
    plugins.push((mod.default ?? mod)(options));
  }
  return [...plugins, last];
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

export default defineConfig(async () => {
  const record = stylesheetRecord();
  return {
    plugins: [svelte(), sourceCopyrightHeaders(), record.vite],
    css: { postcss: { plugins: await postcssPlugins(record.postcss) } },
    resolve: {
      alias: {
        '$lib': path.resolve('./src/lib'),
        // go-xkms's TypeScript SDK is not published to a registry, so the SSH
        // console client it ships is vendored from go-xkms v0.67.0-alpha
        // (src/lib/vendor/go-xkms-sdk/README.md).
        '@go-xkms/sdk/ssh-console': path.resolve('./src/lib/vendor/go-xkms-sdk/ssh-console.ts'),
        // Pin the console's bare xterm imports to this app's copy so only one
        // Terminal implementation ships.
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
  };
});
