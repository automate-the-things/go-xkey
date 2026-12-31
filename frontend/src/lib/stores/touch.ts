import { get, writable } from 'svelte/store';

export interface TouchRequestInfo {
  /** The name of the request; the answer to the prompt sends it back. */
  request: string;
  /** Grows with each request the backend makes, over the life of its process. */
  order: number;
  operation: string;
  rp_id: string;
  rp_name: string;
  user_name: string;
}

export const touchPending = writable(false);
export const touchRequest = writable<TouchRequestInfo | null>(null);

/**
 * The highest number of a request seen or resolved so far. The backend holds one
 * request, so each request up to this number is over or was replaced. It never
 * goes down: the backend numbers the requests of its whole process in one row,
 * also over a new authenticator, and a new process loads this page anew.
 */
let newestOrder = 0;

/** Opens the prompt of a request, unless a newer one came first or it is over. */
export function setTouchPending(info: TouchRequestInfo): void {
  if (info.order <= newestOrder) return;
  newestOrder = info.order;
  touchRequest.set(info);
  touchPending.set(true);
}

/**
 * Closes the prompt of the resolved request, and that of each older one, which
 * the resolved request had replaced. The prompt of a newer request stays. The
 * events of a request can arrive in either order: a request whose number is
 * resolved here opens no prompt later.
 */
export function resolveTouch(order: number): void {
  newestOrder = Math.max(newestOrder, order);
  const shown = get(touchRequest);
  if (shown && shown.order <= order) clearTouchPending();
}

export function clearTouchPending(): void {
  touchRequest.set(null);
  touchPending.set(false);
}
