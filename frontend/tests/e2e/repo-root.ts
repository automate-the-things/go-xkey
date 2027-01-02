import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * The root of this repository, found from the place of this file, so that it
 * does not depend on the directory Playwright is started in.
 */
export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');

/**
 * The directory of a Go module in the module cache, at the version go.mod pins.
 * The app is built from these files, so the source of a dependency that a test
 * reads is the source the app runs.
 */
export function goModuleDir(modulePath: string): string {
  const dir = execFileSync('go', ['list', '-m', '-f', '{{.Dir}}', modulePath], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  }).trim();
  if (!dir) {
    throw new Error(`${modulePath} is not in the Go module cache: run "go mod download"`);
  }
  return dir;
}
