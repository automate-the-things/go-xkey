// @vitest-environment node
import { describe, it, expect } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import path from 'path';
import { build } from 'vite';
import type { Plugin, Rollup, UserConfig } from 'vite';
import viteConfig, {
  aliasLines,
  dependencyFile,
  noOutsideParts,
  outsidePartsOfCss,
  outsidePartsOfHtml,
  shippedStylesheets,
  stylesheetPaths,
  stylesheetRecord,
} from './vite.config';

/**
 * Vite reports module IDs with forward slashes on every platform. The
 * notices plugin must still recognise a bundled dependency file on Windows,
 * where the native separator is a backslash, or the xterm.js credits drop
 * out of the source-header section.
 */
describe('dependencyFile', () => {
  it('recognises a slash-separated Vite ID as a dependency file on Windows', () => {
    const id = 'C:/src/xkey/frontend/node_modules/@xterm/xterm/lib/xterm.mjs?v=1';
    expect(dependencyFile(id, path.win32)).toBe(
      'C:\\src\\xkey\\frontend\\node_modules\\@xterm\\xterm\\lib\\xterm.mjs',
    );
  });

  it('recognises a dependency file on POSIX', () => {
    const id = '/src/xkey/frontend/node_modules/@xterm/xterm/lib/xterm.mjs';
    expect(dependencyFile(id, path.posix)).toBe(id);
  });

  it('skips an application source file', () => {
    expect(dependencyFile('C:/src/xkey/frontend/src/main.ts', path.win32)).toBeNull();
    expect(dependencyFile('/src/xkey/frontend/src/main.ts', path.posix)).toBeNull();
  });
});

/**
 * The licence inventory reads the stylesheet record line by line as paths
 * relative to the frontend directory, so every platform must write the same
 * forward-slash lines, once each, and only stylesheets.
 */
describe('stylesheetPaths', () => {
  it('records a stylesheet and the package stylesheet it imports, relative and sorted, on POSIX', () => {
    const ids = [
      '/src/xkey/frontend/src/app.css',
      '/src/xkey/frontend/node_modules/tailwindcss/index.css',
      '/src/xkey/frontend/src/app.css?direct',
      '/src/xkey/frontend/src/App.svelte',
    ];
    expect(stylesheetPaths('/src/xkey/frontend', ids, path.posix)).toEqual([
      'node_modules/tailwindcss/index.css',
      'src/app.css',
    ]);
  });

  it('writes forward slashes on Windows', () => {
    const ids = [
      'C:\\src\\xkey\\frontend\\node_modules\\@xterm\\xterm\\css\\xterm.css',
      'C:/src/xkey/frontend/src/app.css',
    ];
    expect(stylesheetPaths('C:\\src\\xkey\\frontend', ids, path.win32)).toEqual([
      'node_modules/@xterm/xterm/css/xterm.css',
      'src/app.css',
    ]);
  });
});


/**
 * PostCSS processes every stylesheet the module graph reaches, before the
 * bundler drops unused modules. Only a stylesheet whose module an emitted
 * chunk holds ships, so only its reads reach the record.
 */
describe('shippedStylesheets', () => {
  const read = new Map<string, string[]>([
    ['/f/src/app.css', ['/f/src/app.css', '/f/node_modules/tailwindcss/index.css']],
    // Vite hands PostCSS the module's whole id, its query included.
    ['/f/src/unused.css?inline', ['/f/src/unused.css', '/f/node_modules/unused-pkg/x.css']],
  ]);

  it('keeps what a stylesheet an emitted chunk holds read', () => {
    expect(shippedStylesheets(read, ['/f/src/main.ts', '/f/src/app.css'], path.posix).sort()).toEqual([
      '/f/node_modules/tailwindcss/index.css',
      '/f/src/app.css',
    ]);
  });

  it('drops what an unused ?inline import read, as the bundler drops its module', () => {
    expect(shippedStylesheets(read, ['/f/src/main.ts', '/f/src/app.css'], path.posix)).not.toContain(
      '/f/node_modules/unused-pkg/x.css',
    );
  });

  it('keeps an ?inline stylesheet a chunk holds', () => {
    expect(shippedStylesheets(read, ['/f/src/unused.css?inline'], path.posix)).toEqual([
      '/f/src/unused.css',
      '/f/node_modules/unused-pkg/x.css',
    ]);
  });

  it('drops the ?inline reads of a stylesheet a chunk holds only as ?raw or ?url', () => {
    for (const query of ['?raw', '?url', '?inline&raw', '']) {
      expect(shippedStylesheets(read, [`/f/src/unused.css${query}`], path.posix)).toEqual([]);
    }
    expect(shippedStylesheets(read, ['/f/src/app.css?raw'], path.posix)).toEqual([]);
  });

  it('matches a slash-separated Vite id to the native PostCSS path on Windows', () => {
    const win = new Map([['C:\\f\\src\\app.css', ['C:\\f\\node_modules\\tailwindcss\\index.css']]]);
    expect(shippedStylesheets(win, ['C:/f/src/app.css'], path.win32)).toEqual([
      'C:\\f\\node_modules\\tailwindcss\\index.css',
    ]);
  });
});

/**
 * What the tests above take for granted (the ids PostCSS and the chunks
 * name, and the modules the bundler drops), checked on a real production
 * build of a small app: it writes the record the licence inventory reads.
 */
describe('stylesheetRecord', () => {
  it('records the stylesheets a production build ships, and no dropped or raw one', async () => {
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'xkey-stylesheet-record-')));
    const write = (file: string, text: string) => {
      mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
      writeFileSync(path.join(root, file), text);
    };
    try {
      for (const name of ['app-pkg', 'kept-pkg', 'dropped-pkg', 'raw-pkg', 'url-pkg']) {
        write(`node_modules/${name}/package.json`, JSON.stringify({ name, version: '1.0.0' }));
        write(`node_modules/${name}/index.css`, `.${name} { color: red; }\n`);
      }
      write('index.html', '<script type="module" src="/src/main.js"></script>\n');
      write('src/app.css', '@import "app-pkg/index.css";\n@import "$lib/theme.css";\n.app { color: blue; }\n');
      write('src/lib/theme.css', '.theme { color: blue; }\n');
      write('src/kept.css', '@import "kept-pkg/index.css";\n.kept { color: blue; }\n');
      write('src/dropped.css', '@import "dropped-pkg/index.css";\n.dropped { color: blue; }\n');
      write('src/mixed.css', '@import "raw-pkg/index.css";\n.mixed { color: blue; }\n');
      write('src/linked.css', '@import "url-pkg/index.css";\n.linked { color: blue; }\n');
      write('src/main.js', [
        "import './app.css';",
        "import kept from './kept.css?inline';",
        "import dropped from './dropped.css?inline';",
        "import raw from './mixed.css?raw';",
        "import mixed from './mixed.css?inline';",
        "import linked from './linked.css?url';",
        'console.log(kept, raw, linked);',
        '',
      ].join('\n'));

      const record = stylesheetRecord();
      await build({
        root,
        configFile: false,
        logLevel: 'silent',
        plugins: [record.vite],
        css: { postcss: { plugins: [record.postcss] } },
        resolve: {
          alias: {
            '$lib': path.join(root, 'src/lib'),
            '@go-xkms/sdk/ssh-console': path.join(root, 'src/lib/vendor/go-xkms-sdk/ssh-console.ts'),
          },
        },
      });

      // The inventory finds the vendored SDK, and the file an aliased
      // @import names, through this record.
      expect(readFileSync(path.join(root, 'node_modules/.cache/xkey-licence/aliases.txt'), 'utf8')).toBe(
        '$lib\tsrc/lib\n@go-xkms/sdk/ssh-console\tsrc/lib/vendor/go-xkms-sdk/ssh-console.ts\n',
      );

      expect(readFileSync(path.join(root, 'node_modules/.cache/xkey-licence/stylesheets.txt'), 'utf8')).toBe(
        [
          'node_modules/app-pkg/index.css',
          'node_modules/kept-pkg/index.css',
          'node_modules/url-pkg/index.css',
          'src/app.css',
          'src/kept.css',
          'src/lib/theme.css',
          'src/linked.css',
          '',
        ].join('\n'),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 60_000);
});

/**
 * The licence inventory finds the vendored go-xkms SDK through the aliases
 * the build resolved, so the record holds each string alias and its target
 * relative to the frontend directory.
 */
describe('aliasLines', () => {
  it('records string aliases with relative forward-slash targets, sorted', () => {
    const aliases = [
      { find: '@go-xkms/sdk/ssh-console', replacement: '/f/src/lib/vendor/go-xkms-sdk/ssh-console.ts' },
      { find: /^\/?@vite\/client/, replacement: '/@fs/f/node_modules/vite/dist/client/client.mjs' },
      { find: '$lib', replacement: '/f/src/lib' },
      { find: 'bare', replacement: 'other-pkg' },
    ];
    expect(aliasLines('/f', aliases, path.posix)).toEqual([
      '$lib\tsrc/lib',
      '@go-xkms/sdk/ssh-console\tsrc/lib/vendor/go-xkms-sdk/ssh-console.ts',
      'bare\tother-pkg',
    ]);
  });

  it('writes forward slashes on Windows', () => {
    const aliases = [{ find: '@go-xkms/sdk', replacement: 'C:\\f\\src\\lib\\vendor\\go-xkms-sdk' }];
    expect(aliasLines('C:\\f', aliases, path.win32)).toEqual(['@go-xkms/sdk\tsrc/lib/vendor/go-xkms-sdk']);
  });
});

/**
 * The window takes every part from the program itself, so the build refuses
 * a bundle that names an outside address as a part to load, and lets an
 * address in a text or behind a link of the user pass.
 */
describe('noOutsideParts', () => {
  const PAGE = '<!doctype html><html><head></head><body><script type="module" src="/src/main.js"></script></body></html>\n';

  /** Builds a small program of files and returns the build's error message, or null when it passes. */
  async function buildError(files: Record<string, string>): Promise<string | null> {
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'xkey-outside-parts-')));
    try {
      for (const [file, text] of Object.entries({ 'index.html': PAGE, 'src/main.js': "import './app.css';\n", 'src/app.css': 'p { color: red; }\n', ...files })) {
        mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
        writeFileSync(path.join(root, file), text);
      }
      await build({ root, configFile: false, logLevel: 'silent', plugins: [noOutsideParts()], css: { postcss: { plugins: [] } }, build: { write: false } });
      return null;
    } catch (error) {
      return (error as Error).message;
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }

  const head = (part: string) => PAGE.replace('<head>', `<head>${part}`);
  const script = (code: string) => `import './app.css';\n${code}\n`;

  it.each<[string, string, string, string]>([
    ['a stylesheet import', 'src/app.css', "@import url('https://fonts.example.com/css2?family=Inter');\n", 'https://fonts.example.com/css2?family=Inter'],
    ['a font of a stylesheet', 'src/app.css', '@font-face { font-family: F; src: url(//cdn.example.com/f.woff2); }\np { font-family: F; }\n', '//cdn.example.com/f.woff2'],
    ['a picture of a stylesheet', 'src/app.css', 'p { background: url("https://cdn.example.com/p.png"); }\n', 'https://cdn.example.com/p.png'],
    ['a stylesheet of the page', 'index.html', head('<link rel="stylesheet" href="https://cdn.example.com/a.css">'), 'https://cdn.example.com/a.css'],
    ['a script of the page', 'index.html', head('<script src="https://cdn.example.com/a.js"></script>'), 'https://cdn.example.com/a.js'],
    ['a connection of the page', 'index.html', head('<link rel="preconnect" href="https://cdn.example.com">'), 'https://cdn.example.com'],
    ['a module of a script', 'src/main.js', script("import('https://cdn.example.com/m.js').then(console.log);"), 'https://cdn.example.com/m.js'],
    ['a request of a script', 'src/main.js', script("fetch('https://api.example.com/v1').then(console.log);"), 'https://api.example.com/v1'],
    ['a picture a script sets', 'src/main.js', script("const i = document.createElement('img'); i.src = 'https://cdn.example.com/i.png'; document.body.append(i);"), 'https://cdn.example.com/i.png'],
    ['a picture in the markup of a script', 'src/main.js', script("document.body.innerHTML = '<p><img alt=\"\" src=\"https://cdn.example.com/i.png\"></p>';"), 'https://cdn.example.com/i.png'],
  ])('a part loaded from an outside address fails the build: %s', async (_part, file, text, address) => {
    const message = await buildError({ [file]: text });
    expect(message).toContain(address);
    expect(message).toContain(file);
  }, 60_000);

  it('a link of the user and an address in a text pass the build', async () => {
    const message = await buildError({
      'index.html': head('<!-- <script src="https://cdn.example.com/a.js"></script> --><link rel="license" href="https://example.com/licence">'),
      'src/app.css': '/* url(https://example.com/a.png) */\np { background: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\'/%3E"); }\n',
      'src/main.js': script(
        "const ns = 'http://www.w3.org/2000/svg';\n" +
          "document.body.innerHTML = '<a href=\"https://example.com/help\">Help</a><input placeholder=\"https://example.com\"><p>See https://example.com</p>';\n" +
          'document.body.append(document.createElementNS(ns, "svg"));',
      ),
    });
    expect(message).toBeNull();
  }, 60_000);

  it('reads each form a part is named in', () => {
    expect(outsidePartsOfCss('@import "//a.example/a.css";@namespace svg url(http://www.w3.org/2000/svg);')).toEqual(['//a.example/a.css']);
    expect(outsidePartsOfCss('p{background:image-set("a.png" 1x,"https://a.example/b.png" 2x)}')).toEqual(['https://a.example/b.png']);
    expect(outsidePartsOfHtml('<img srcset="/a.png 1x, https://a.example/b.png 2x">')).toEqual(['https://a.example/b.png']);
    expect(outsidePartsOfHtml('<svg><image href="https://a.example/b.svg"/></svg>')).toEqual(['https://a.example/b.svg']);
    expect(outsidePartsOfHtml('<p style="background: url(https://a.example/b.png)">')).toEqual(['https://a.example/b.png']);
  });
});

describe('the production build', () => {
  it('the fonts of the window are in the bundle', async () => {
    const config = await (viteConfig as unknown as () => Promise<UserConfig>)();
    // The build that ships writes the record of its stylesheets; this one must not touch it.
    const plugins = (config.plugins ?? []).flat().filter((plugin) => (plugin as Plugin)?.name !== 'xkey-stylesheet-record');
    const result = (await build({ ...config, plugins, configFile: false, logLevel: 'silent', build: { ...config.build, write: false } })) as Rollup.RolldownOutput;

    const files = new Set(result.output.map((output) => `/${output.fileName}`));
    const text = (pattern: RegExp) =>
      result.output
        .filter((output) => pattern.test(output.fileName))
        .map((output) => (output.type === 'chunk' ? output.code : String(output.source)))
        .join('\n');
    const css = text(/\.css$/);

    const weights = new Map<string, Set<string>>();
    for (const [face] of css.matchAll(/@font-face\s*\{[^}]*\}/g)) {
      const family = /font-family:\s*["']?([^;"'}]+)/.exec(face)?.[1] ?? '';
      const weight = /font-weight:\s*(\w+)/.exec(face)?.[1] ?? '400';
      weights.set(family, (weights.get(family) ?? new Set()).add(weight));
      const sources = [...face.matchAll(/url\(["']?([^"')]+)/g)].map((match) => match[1]);
      expect(sources).not.toHaveLength(0);
      for (const source of sources) expect(files).toContain(source);
    }
    expect([...weights.keys()].sort()).toEqual(['Inter', 'JetBrains Mono']);
    for (const family of weights.values()) expect([...family].sort()).toEqual(['400', '500', '600', '700']);

    expect(css + text(/\.(html|js)$/)).not.toMatch(/fonts\.(googleapis|gstatic)\.com/);

    const notices = text(/THIRD-PARTY-NOTICES\.md$/);
    for (const name of ['@fontsource/inter', '@fontsource/jetbrains-mono']) {
      const section = notices.split('\n## ').find((part) => part.startsWith(`${name} - `));
      expect(section).toContain('SIL OPEN FONT LICENSE');
    }
  }, 120_000);
});
