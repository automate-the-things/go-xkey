import { get, writable } from 'svelte/store';

export interface TouchRequestInfo {
  /** The name of the request; the answer to the prompt sends it back. */
  request: string;
  /** Grows with each request the backend makes, over the life of its process. */
  order?: number;
  operation: string;
  rp_id: string;
  rp_name: string;
  user_name: string;
}

export const touchPending = writable(false);
export const touchRequest = writable<TouchRequestInfo | null>(null);

/**
 * The highest number of a request seen so far; an older request is ignored. It
 * never goes down: the backend numbers the requests of its whole process in one
 * row, also over a new authenticator, and a new process loads this page anew.
 */
let newestOrder = 0;

/**
 * Each request has two events, its request and its resolution, in either order.
 * These sets hold the names of which only one event has arrived. A resolution
 * without its request keeps that request from opening a prompt. Both are bounded:
 * once newer requests have arrived, the number refuses an old one just as well.
 */
const awaitingResolution = new Set<string>();
const resolvedEarly = new Set<string>();
export const MAX_REMEMBERED = 32;

function remember(names: Set<string>, name: string): void {
  names.add(name);
  if (names.size > MAX_REMEMBERED) {
    const [oldest] = names;
    names.delete(oldest);
  }
}

/** Opens the prompt of a request, unless a newer one came first or it is over. */
export function setTouchPending(info: TouchRequestInfo): void {
  const { request, order } = info;
  const over = resolvedEarly.delete(request);
  if (!over) remember(awaitingResolution, request);
  if (order !== undefined) {
    if (order <= newestOrder) return;
    newestOrder = order;
    // The backend holds one request: a newer one has replaced what is shown.
    clearTouchPending();
  }
  if (over) return;
  touchRequest.set(info);
  touchPending.set(true);
}

/** Closes the prompt of the named request; the prompt of another one stays. */
export function resolveTouch(request: string | undefined): void {
  if (!request) return;
  if (!awaitingResolution.delete(request)) remember(resolvedEarly, request);
  if (get(touchRequest)?.request === request) clearTouchPending();
}

export function clearTouchPending(): void {
  touchRequest.set(null);
  touchPending.set(false);
}
