// @vitest-environment node
import { describe, it, expect } from 'vitest';
import path from 'path';
import { aliasLines, dependencyFile, shippedStylesheets, stylesheetPaths } from './vite.config';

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
    ['/f/src/unused.css', ['/f/src/unused.css', '/f/node_modules/unused-pkg/x.css']],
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

  it('matches a slash-separated Vite id to the native PostCSS path on Windows', () => {
    const win = new Map([['C:\\f\\src\\app.css', ['C:\\f\\node_modules\\tailwindcss\\index.css']]]);
    expect(shippedStylesheets(win, ['C:/f/src/app.css'], path.win32)).toEqual([
      'C:\\f\\node_modules\\tailwindcss\\index.css',
    ]);
  });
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
