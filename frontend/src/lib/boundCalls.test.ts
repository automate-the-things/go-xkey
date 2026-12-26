import { describe, it, expect } from 'vitest';
import { backendCalls, boundMethods, callProblems, isNamed } from './boundCalls';

const declarations = import.meta.glob<string>('/wailsjs/go/services/*.d.ts', {
  query: '?raw', import: 'default', eager: true,
});
const sources = import.meta.glob<string>(['/src/**/*.{ts,svelte}', '!/src/**/*.test.ts', '!/src/**/*.d.ts'], {
  query: '?raw', import: 'default', eager: true,
});

/** The calls without a bound method that the tree may hold, each exactly once. */
const EXCEPTIONS = [
  { file: '/src/lib/components/PairAgentDialog.svelte', service: 'AgentService', method: 'Pair' },
  // The method is not bound. Issue #117 waits for a decision whether to bind, rework or remove the field.
  { file: '/src/views/Settings.svelte', service: 'PINService', method: 'SetPINMaxAttempts' },
];

/**
 * The calls that take the method from a parameter or a reactive value, so the
 * guard cannot check them. A new one fails the test: name the method in the
 * call instead of adding it here.
 */
const UNNAMED = [
  '/src/lib/components/TPMPolicyPanel.svelte',
  '/src/lib/components/TPMProvisionKeyDialog.svelte',
  '/src/views/IdentityKeys.svelte',
  '/src/views/IdentityKeys.svelte',
  '/src/views/TPM.svelte',
  '/src/views/TPM.svelte',
];

const bound = boundMethods(declarations);
const calls = Object.entries(sources).flatMap(([file, source]) => backendCalls(file, source));

type Call = (typeof calls)[number];
type Exception = (typeof EXCEPTIONS)[number];

const matches = (call: Call, { file, service, method }: Exception) =>
  call.file === file && call.services.includes(service) && call.methods.includes(method);
const isException = (call: Call) => EXCEPTIONS.some((exception) => matches(call, exception));
const occurrences = ({ file, service, method }: Exception, count: number) =>
  `${file}: ${service}.${method} occurs ${count} time(s)`;

describe('calls to bound Go methods', () => {
  it('name a bound method and pass its number of arguments', () => {
    expect(bound.size).toBeGreaterThan(0);
    expect(EXCEPTIONS.map((exception) => occurrences(exception, calls.filter((call) => matches(call, exception)).length)))
      .toEqual(EXCEPTIONS.map((exception) => occurrences(exception, 1)));
    const checked = calls.filter((call) => isNamed(call) && !isException(call));
    expect(checked.length).toBeGreaterThan(0);
    expect(checked.flatMap((call) => callProblems(call, bound))).toEqual([]);
  });

  it('name the service and the method, except the known ones', () => {
    expect(calls.filter((call) => !isNamed(call)).map((call) => call.file).sort()).toEqual(UNNAMED);
  });
});

const component = (code: string) => `<script lang="ts">\n  async function run(): Promise<void> {\n    ${code};\n  }\n</script>\n`;
const module = (code: string) => `\n\n${code};\n`;

describe.each([['x.svelte', component], ['x.ts', module]])('the guard in %s', (file, wrap) => {
  const problems = (code: string) => backendCalls(file, wrap(code)).flatMap((call) => callProblems(call, bound));

  it('accepts a correct call over several lines with a type argument', () => {
    expect(problems(`await callBackend<Array<{ a: string }>>(\n'BarrierService',\n'Unseal',\n'pw', 'tpm2')`)).toEqual([]);
  });

  it('fails a wrong method name', () => {
    expect(problems(`await callBackendVoidWithError('BarrierService', 'AutoUnseal')`))
      .toEqual([`${file}:3: BarrierService.AutoUnseal is not a bound method`]);
  });

  it('fails a wrong number of arguments', () => {
    expect(problems(`await callBackendVoid('BarrierService', 'Unseal', 'pw')`))
      .toEqual([`${file}:3: BarrierService.Unseal takes 2 argument(s), the call passes 1`]);
  });

  it('follows a constant, and checks each method it can choose', () => {
    expect(problems(`const m = lock ? 'Seal' : 'Nope'; await callBackend('BarrierService', m)`))
      .toEqual([`${file}:3: BarrierService.Nope is not a bound method`]);
  });

  it.each([
    ['a method the source does not name', `await callBackendWithError('BarrierService', name)`],
    ['a service the source does not name', `await callBackend(name, 'Seal')`],
    ['a constant whose name is bound twice', `const m = 'Seal'; const f = (m: string) => callBackend('BarrierService', m)`],
    ['a helper used as a value', `const call = callBackend`],
  ])('reports %s', (_case, code) => {
    expect(problems(code)).toEqual([expect.stringContaining('cannot be checked')]);
  });

  it('reports a spread argument', () => {
    expect(problems(`await callBackend('BarrierService', 'Unseal', ...rest)`))
      .toEqual([expect.stringContaining('cannot be counted')]);
  });
});

describe('the guard', () => {
  it('reports a renamed import', () => {
    expect(backendCalls('x.ts', `import { callBackend as call } from '$lib/api/backend';`).filter((call) => !isNamed(call)))
      .toHaveLength(1);
  });

  it('checks a call in the markup', () => {
    const source = `<button on:click={() => callBackend('BarrierService', 'Nope')}>x</button>`;
    expect(backendCalls('x.svelte', source).flatMap((call) => callProblems(call, bound)))
      .toEqual(['x.svelte:1: BarrierService.Nope is not a bound method']);
  });
});
