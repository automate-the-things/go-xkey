import { get, writable } from 'svelte/store';

export interface TouchRequestInfo {
  /** The name of the request; the answer to the prompt sends it back. */
  request: string;
  operation: string;
  rp_id: string;
  rp_name: string;
  user_name: string;
}

export const touchPending = writable(false);
export const touchRequest = writable<TouchRequestInfo | null>(null);

export function setTouchPending(info: TouchRequestInfo): void {
  touchRequest.set(info);
  touchPending.set(true);
}

/** Closes the prompt of the named request; the prompt of another one stays. */
export function resolveTouch(request: string | undefined): void {
  if (get(touchRequest)?.request === request) clearTouchPending();
}

export function clearTouchPending(): void {
  touchRequest.set(null);
  touchPending.set(false);
}
