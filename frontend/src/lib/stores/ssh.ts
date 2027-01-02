import { writable, get } from 'svelte/store';
import {
  isWailsAvailable,
  callBackendWithError,
  callBackendVoidWithError,
  SSHConnectService,
  SSHConsoleService,
} from '$lib/api/backend';

/** The console mode used when no per-profile override is set. */
export type ConsoleMode = 'system' | 'embedded' | '';

const STORAGE_KEY = 'xkey:ssh:console_mode';
const HOSTKEY_STORAGE_KEY = 'xkey:ssh:hostkey_checking';
const KNOWN_HOSTS_STORAGE_KEY = 'xkey:ssh:known_hosts_policy';

function persistedStore<T extends string>(key: string, fallback: T) {
  const initial = (localStorage.getItem(key) as T) ?? fallback;
  const { subscribe, set, update } = writable<T>(initial);

  return {
    subscribe,
    set(value: T) {
      localStorage.setItem(key, value);
      set(value);
    },
    update,
  };
}

/** Global default SSH console mode, persisted in localStorage. */
export const sshDefaultConsoleMode = persistedStore<ConsoleMode>(STORAGE_KEY, 'system');

/** Host-key checking policy ('ask' | 'yes' | 'accept-new'), persisted. */
export const sshHostKeyChecking = persistedStore<string>(HOSTKEY_STORAGE_KEY, 'ask');

/** Known-hosts store policy ('barrier' | 'system' | 'both'), persisted. */
export const sshKnownHostsPolicy = persistedStore<string>(KNOWN_HOSTS_STORAGE_KEY, 'barrier');

/**
 * Pushes the persisted SSH policies to the backend services. Called at app
 * startup (and after Settings changes) so the backend defaults never drift
 * from what the Settings page displays — the embedded console and the
 * system-terminal path always share the user's chosen policies.
 */
export async function applySSHPolicies(): Promise<void> {
  if (!isWailsAvailable()) return;
  const checking = get(sshHostKeyChecking);
  const knownHosts = get(sshKnownHostsPolicy);
  await Promise.all([
    SSHConnectService.setStrictHostKeyChecking(checking),
    SSHConsoleService.setHostKeyPolicy(checking),
    SSHConnectService.setKnownHostsPolicy(knownHosts),
    SSHConsoleService.setKnownHostsPolicy(knownHosts),
  ]);
}

/** A host key the app has pinned, as SSHHostKeyService lists it. */
export interface SSHHostKeyEntry {
  host: string;
  fingerprint: string;
  algorithm: string;
  source: string;
  added_at: string;
}

/** An authorized key, as SSHAuthorizedKeyService lists it. */
export interface SSHAuthorizedKeyEntry {
  name: string;
  line: string;
  /** Empty, as is algorithm, when the line cannot be read. */
  fingerprint: string;
  algorithm: string;
  options?: string[];
  comment?: string;
}

/** A list of the SSH store. A failed load sets error and keeps the entries. */
export interface SSHStoreList<T> {
  entries: T[];
  /** True once a load has succeeded, so an empty list means the store is empty. */
  loaded: boolean;
  error?: string;
}

/** A list that read fills. Of overlapping loads the last one started counts. */
function storeList<T>(read: () => Promise<{ result: T[] | null; error?: string }>) {
  const { subscribe, update } = writable<SSHStoreList<T>>({ entries: [], loaded: false });
  let started = 0;

  return {
    subscribe,
    async load(): Promise<void> {
      const turn = ++started;
      const { result, error } = await read();
      if (turn !== started) return;
      update((list) =>
        error === undefined ? { entries: result ?? [], loaded: true } : { ...list, error },
      );
    },
  };
}

/** The host keys the app has pinned. */
export function createSSHHostKeys() {
  const list = storeList(() =>
    callBackendWithError<SSHHostKeyEntry[]>('SSHHostKeyService', 'ListHostKeys'),
  );
  return {
    ...list,
    remove: (host: string) => callBackendVoidWithError('SSHHostKeyService', 'RemoveHostKey', host),
  };
}

/**
 * The outcome of a change to an authorized key. Unlike callBackendVoidWithError
 * it does not log the error, which can repeat the line or the name that was typed.
 */
async function changeAuthorizedKey(
  method: 'AddAuthorizedKey' | 'RemoveAuthorizedKey',
  ...args: string[]
): Promise<{ ok: boolean; error?: string }> {
  try {
    await (window.go.services as any).SSHAuthorizedKeyService[method](...args);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

/** The authorized keys of the local store. The service checks each new one. */
export function createSSHAuthorizedKeys() {
  const list = storeList(() =>
    callBackendWithError<SSHAuthorizedKeyEntry[]>('SSHAuthorizedKeyService', 'ListAuthorizedKeys'),
  );
  return {
    ...list,
    add: (name: string, line: string) => changeAuthorizedKey('AddAuthorizedKey', name, line),
    remove: (name: string) => changeAuthorizedKey('RemoveAuthorizedKey', name),
  };
}
