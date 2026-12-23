// @vitest-environment node
import { describe, it, expect } from 'vitest';
import path from 'path';
import { dependencyFile, stylesheetPaths } from './vite.config';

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
