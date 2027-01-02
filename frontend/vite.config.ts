import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import type { Plugin } from 'vite';
import type { AcceptedPlugin, Plugin as PostcssPlugin } from 'postcss';
import path from 'path';
import { pathToFileURL } from 'url';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';

const NOTICES = 'THIRD-PARTY-NOTICES.md';

/**
 * Where the production build records, for scripts/licence-inventory.sh, the
 * stylesheets it ships and the aliases it resolved, relative to the frontend
 * directory. They lie outside dist, so they never ship, and inside
 * node_modules, which git does not track and npm ci empties.
 */
const STYLESHEET_RECORD = 'node_modules/.cache/xkey-licence/stylesheets.txt';
const ALIAS_RECORD = 'node_modules/.cache/xkey-licence/aliases.txt';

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
 * Returns the files the stylesheets among moduleIds read: each stylesheet
 * and what PostCSS inlined into it, from read (the module id PostCSS
 * processed to the files it read). moduleIds are the ids of the modules the
 * emitted chunks hold, so a stylesheet whose importing module the build
 * dropped (an unused `?inline` import) is not among them, and neither is
 * what it imports. The ids are matched whole, query included: Vite processes
 * each variant of a stylesheet as a module of its own, and a `?raw` one,
 * which holds the source text, is not processed at all.
 */
export function shippedStylesheets(
  read: Map<string, Iterable<string>>,
  moduleIds: Iterable<string>,
  p: path.PlatformPath = path,
): string[] {
  const byId = new Map<string, Iterable<string>>();
  for (const [id, deps] of read) byId.set(p.normalize(id), deps);
  const shipped = new Set<string>();
  for (const id of moduleIds) {
    const deps = byId.get(p.normalize(id));
    if (deps) for (const dep of deps) shipped.add(dep);
  }
  return [...shipped];
}

/**
 * Returns the lines of ALIAS_RECORD: each string alias the build resolved,
 * a tab, and its replacement, relative to root with forward slashes when it
 * is a path, sorted. RegExp aliases (Vite's own for its client) are left
 * out: the inventory reads only package names.
 */
export function aliasLines(
  root: string,
  aliases: readonly { find: string | RegExp; replacement: string }[],
  p: path.PlatformPath = path,
): string[] {
  const lines: string[] = [];
  for (const { find, replacement } of aliases) {
    if (typeof find !== 'string') continue;
    const target = p.isAbsolute(replacement)
      ? p.relative(p.normalize(root), p.normalize(replacement)).split(p.sep).join('/') || '.'
      : replacement;
    lines.push(`${find}\t${target}`);
  }
  return lines.sort();
}

/**
 * Records every stylesheet the production build ships: each one PostCSS
 * processes whose module an emitted chunk holds, and each one PostCSS
 * inlines into such a stylesheet (an @import of a package's stylesheet, and
 * that stylesheet's own imports). Tailwind's stylesheet reaches the bundle
 * this way, and the license notices do not name it, so the licence
 * inventory reads this record. The PostCSS plugin collects what each
 * stylesheet reads; the Vite plugin keeps the stylesheets the bundle's
 * chunks hold, leaving out the virtual ids the Svelte preprocessor gives
 * component styles, and writes the record once the bundle is out, with the
 * resolved aliases beside it (the inventory finds the vendored go-xkms SDK
 * through them).
 */
export function stylesheetRecord(): { postcss: PostcssPlugin; vite: Plugin; files: () => string[] } {
  const read = new Map<string, Set<string>>();
  let shipped: string[] = [];
  let aliases: string[] = [];
  let root = process.cwd();
  return {
    files: () => [...read.values()].flatMap((deps) => [...deps]),
    postcss: {
      postcssPlugin: 'xkey-stylesheet-record',
      OnceExit(css, { result }) {
        // Vite names the module id here, its query included.
        const id = css.source?.input.file;
        if (!id) return;
        const deps = read.get(id) ?? new Set<string>([id.split('?')[0]]);
        for (const message of result.messages) {
          if (message.type === 'dependency' && typeof message.file === 'string') deps.add(message.file);
        }
        read.set(id, deps);
      },
    },
    vite: {
      name: 'xkey-stylesheet-record',
      apply: 'build',
      configResolved(config) {
        root = config.root;
        aliases = aliasLines(root, config.resolve.alias);
      },
      buildStart() {
        read.clear();
        shipped = [];
        rmSync(path.join(root, STYLESHEET_RECORD), { force: true });
        rmSync(path.join(root, ALIAS_RECORD), { force: true });
      },
      generateBundle(_options, bundle) {
        const ids: string[] = [];
        for (const output of Object.values(bundle)) {
          if (output.type === 'chunk') ids.push(...output.moduleIds);
        }
        shipped = shippedStylesheets(read, ids);
      },
      writeBundle() {
        const record = path.join(root, STYLESHEET_RECORD);
        mkdirSync(path.dirname(record), { recursive: true });
        writeFileSync(record, stylesheetPaths(root, shipped.filter((file) => existsSync(file))).map((line) => `${line}\n`).join(''));
        writeFileSync(path.join(root, ALIAS_RECORD), aliases.map((line) => `${line}\n`).join(''));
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

/** Matches an address outside the program: one that names a server. */
const OUTSIDE = String.raw`(?:(?:https?|wss?|ftp):|\/\/)`;
const OUTSIDE_ADDRESS = new RegExp(`^\\s*${OUTSIDE}`, 'i');

/** The <link> relations that name a document for the reader and load nothing. */
const LINK_TEXT_ONLY = new Set(['alternate', 'author', 'bookmark', 'canonical', 'help', 'license', 'next', 'prev', 'search']);

/** The functions and constructors whose first argument is an address they load. */
const LOADERS = new Set(['fetch', 'importScripts', 'EventSource', 'SharedWorker', 'WebSocket', 'Worker']);

/** Returns the outside addresses a stylesheet loads: its imports, and its url() and image-set() parts. */
export function outsidePartsOfCss(css: string): string[] {
  const code = css.replace(/\/\*[\s\S]*?\*\//g, '').replace(/@namespace[^;]*;/gi, '');
  const found: string[] = [];
  const address = `["']?\\s*(${OUTSIDE}[^"')\\s;]*)`;
  for (const start of [String.raw`@import\s*`, String.raw`url\(\s*`, String.raw`image-set\([^;{}]*?["']`]) {
    for (const match of code.matchAll(new RegExp(start + address, 'gi'))) found.push(match[1]);
  }
  return [...new Set(found)];
}

/**
 * Returns the outside addresses a page or a piece of markup loads. The
 * address of a link that the user opens (<a href>, <form action>) is not one.
 */
export function outsidePartsOfHtml(html: string): string[] {
  const found: string[] = [];
  const markup = html.replace(/<!--[\s\S]*?-->/g, '');
  for (const style of markup.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style/gi)) found.push(...outsidePartsOfCss(style[1]));
  for (const [, name, text] of markup.matchAll(/<([a-z][\w:-]*)((?:[^"'>]|"[^"]*"|'[^']*')*)/gi)) {
    const tag = name.toLowerCase();
    const attributes = new Map<string, string>();
    for (const [, key, a, b, c] of text.matchAll(/([^\s"'=\/]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g)) {
      attributes.set(key.toLowerCase(), a ?? b ?? c);
    }
    for (const [key, value] of attributes) {
      if (key === 'style') found.push(...outsidePartsOfCss(value));
      if (key === 'srcdoc') found.push(...outsidePartsOfHtml(value));
      const relations = (attributes.get('rel') ?? '').toLowerCase().split(/\s+/);
      const loads =
        key === 'src' || key === 'poster' || key === 'background' || (key === 'data' && tag === 'object') ||
        ((key === 'href' || key === 'xlink:href') &&
          (['image', 'use', 'feimage', 'script'].includes(tag) || (tag === 'link' && !relations.every((r) => LINK_TEXT_ONLY.has(r)))));
      if (loads && OUTSIDE_ADDRESS.test(value)) found.push(value.trim());
      if (key === 'srcset' || key === 'imagesrcset') {
        found.push(...value.split(',').map((part) => part.trim().split(/\s+/)[0]).filter((part) => OUTSIDE_ADDRESS.test(part)));
      }
    }
  }
  return [...new Set(found)];
}

/** A node of the syntax tree that the bundler's parser returns. */
type SyntaxNode = { type: string; [key: string]: unknown };

/**
 * Returns the outside addresses a script loads: a module it imports, the
 * first argument of a loader (fetch, a worker), a `src` it sets, and the
 * parts that the markup and the styles in its strings name, as a compiled
 * Svelte component holds them. An address in any other string is a text.
 */
export function outsidePartsOfScript(program: unknown): string[] {
  const found: string[] = [];
  const isNode = (value: unknown): value is SyntaxNode =>
    typeof value === 'object' && value !== null && typeof (value as SyntaxNode).type === 'string';
  /** Returns the text a literal has, or the text a template literal begins with. */
  const textOf = (value: unknown): string => {
    if (!isNode(value)) return '';
    if (value.type === 'Literal' && typeof value.value === 'string') return value.value;
    if (value.type !== 'TemplateLiteral') return '';
    return (value.quasis as { value: { cooked: string | null } }[])[0]?.value.cooked ?? '';
  };
  const nameOf = (value: unknown): string => {
    if (!isNode(value)) return '';
    if (value.type === 'MemberExpression') return nameOf(value.property) || textOf(value.property);
    return value.type === 'Identifier' ? (value.name as string) : '';
  };
  const address = (value: unknown) => {
    const text = textOf(value);
    if (OUTSIDE_ADDRESS.test(text)) found.push(text.trim());
  };
  const visit = (node: SyntaxNode) => {
    const args = (node.arguments ?? []) as unknown[];
    if (/^(Import|Export).*(Declaration|Expression)$/.test(node.type)) address(node.source);
    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      if (LOADERS.has(nameOf(node.callee))) address(args[0]);
      if (nameOf(node.callee) === 'setAttribute' && textOf(args[0]) === 'src') address(args[1]);
    }
    if (node.type === 'AssignmentExpression' && nameOf(node.left) === 'src') address(node.right);
    const text =
      node.type === 'TemplateLiteral'
        ? (node.quasis as { value: { cooked: string | null } }[]).map((quasi) => quasi.value.cooked ?? '').join('')
        : textOf(node);
    if (text.includes('<')) found.push(...outsidePartsOfHtml(text));
    else if (/url\(|@import|image-set\(/i.test(text)) found.push(...outsidePartsOfCss(text));
    for (const child of Object.values(node)) {
      for (const item of Array.isArray(child) ? child : [child]) if (isNode(item)) visit(item);
    }
  };
  if (isNode(program)) visit(program);
  return [...new Set(found)];
}

/**
 * Fails the build when a stylesheet, a script or a page of the bundle names
 * an outside address as a part to load: the window takes every part from the
 * program itself, and the content policy (pkg/gui/csp.go) would block the
 * part. The bundle is what is checked, so a part that a package brings along
 * counts too. The error names the address, the file of the bundle and, where
 * the address stands in one as written, the source file.
 * stylesheets returns the files of the stylesheets the build read, for the
 * ones PostCSS inlined, which are no modules of their own.
 */
export function noOutsideParts(stylesheets: () => Iterable<string> = () => []): Plugin {
  let root = process.cwd();
  return {
    name: 'xkey-no-outside-parts',
    apply: 'build',
    configResolved(config) {
      root = config.root;
    },
    generateBundle: {
      order: 'post',
      handler(_options, bundle) {
        const sources = new Set<string>();
        for (const id of [...this.getModuleIds(), ...stylesheets()]) {
          // A virtual module, which has no file, begins with a null byte.
          if (!id.startsWith('\0')) sources.add(path.resolve(root, id.split('?')[0]));
        }
        const sourceOf = (address: string): string => {
          const files = [...sources].filter(
            (file) => statSync(file, { throwIfNoEntry: false })?.isFile() && readFileSync(file, 'utf8').includes(address),
          );
          return files.map((file) => path.relative(root, file).split(path.sep).join('/')).sort().join(', ');
        };
        const errors: string[] = [];
        for (const output of Object.values(bundle)) {
          let found: string[] = [];
          if (output.type === 'chunk') {
            found = outsidePartsOfScript(this.parse(output.code));
          } else if (/\.(css|html)$/.test(output.fileName)) {
            const text = typeof output.source === 'string' ? output.source : new TextDecoder().decode(output.source);
            found = output.fileName.endsWith('.css') ? outsidePartsOfCss(text) : outsidePartsOfHtml(text);
          }
          for (const address of found) {
            const source = sourceOf(address);
            errors.push(`${output.fileName}${source && source !== output.fileName ? ` (from ${source})` : ''}: ${address}`);
          }
        }
        if (errors.length > 0) {
          this.error(`a part to load has an address outside the program; build it in instead:\n${errors.join('\n')}`);
        }
      },
    },
  };
}

export default defineConfig(async () => {
  const record = stylesheetRecord();
  return {
    plugins: [svelte(), sourceCopyrightHeaders(), record.vite, noOutsideParts(record.files)],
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
      // A font stays a file of the program at any size: the content policy
      // (pkg/gui/csp.go) allows no data: address for a font.
      assetsInlineLimit: (file) => (/\.woff2?$/.test(file) ? false : undefined),
      // The minifier drops the bundled packages' license comments (xterm.js
      // asks that its copyright and permission notice ship with every copy),
      // so emit every bundled dependency's license text into dist, where the
      // Wails binary embeds it.
      license: { fileName: NOTICES },
    },
  };
});
