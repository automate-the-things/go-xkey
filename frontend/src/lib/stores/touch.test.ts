import { describe, it, expect, beforeEach, vi } from 'vitest';
import { get } from 'svelte/store';
import type { TouchRequestInfo } from './touch';

// The store remembers across requests, so each test loads its own.
let touch: typeof import('./touch');

beforeEach(async () => {
  vi.resetModules();
  touch = await import('./touch');
});

const numbered = (order: number): TouchRequestInfo => ({
  request: `request-${order}`, order, operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u',
});
const shown = () => get(touch.touchRequest)?.request;

describe('touch store', () => {
  it('opens each request once, and never an older one', () => {
    touch.setTouchPending(numbered(2));
    touch.setTouchPending(numbered(1));
    expect(shown()).toBe('request-2');

    touch.resolveTouch('request-2', 2);
    touch.setTouchPending(numbered(2));
    touch.setTouchPending(numbered(1));
    expect(shown()).toBeUndefined();

    touch.setTouchPending(numbered(3));
    expect(shown()).toBe('request-3');
  });

  it('closes a replaced prompt when only the end of the newer request arrives', () => {
    touch.setTouchPending(numbered(1));
    touch.resolveTouch('request-2', 2);
    expect(shown()).toBeUndefined();
    expect(get(touch.touchPending)).toBe(false);

    // The event of the newer request comes last: it is over already.
    touch.setTouchPending(numbered(2));
    expect(shown()).toBeUndefined();
    expect(get(touch.touchPending)).toBe(false);
  });

  it('leaves a newer prompt open when an older request ends', () => {
    touch.setTouchPending(numbered(1));
    touch.setTouchPending(numbered(2));
    touch.resolveTouch('request-1', 1);
    expect(shown()).toBe('request-2');
    expect(get(touch.touchPending)).toBe(true);
  });

  it('opens no prompt for a request that ended any number of requests ago', () => {
    const last = 100;
    for (let i = 1; i <= last; i++) touch.resolveTouch(`request-${i}`, i);
    for (let i = 1; i <= last; i++) {
      touch.setTouchPending(numbered(i));
      expect(shown()).toBeUndefined();
    }
    touch.setTouchPending(numbered(last + 1));
    expect(shown()).toBe(`request-${last + 1}`);
  });

  it('ignores a resolution without a name', () => {
    touch.setTouchPending(numbered(1));
    touch.resolveTouch(undefined);
    touch.resolveTouch('');
    expect(shown()).toBe('request-1');
  });
});
