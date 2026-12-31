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

    touch.resolveTouch('request-2');
    touch.setTouchPending(numbered(2));
    touch.setTouchPending(numbered(1));
    expect(shown()).toBeUndefined();

    touch.setTouchPending(numbered(3));
    expect(shown()).toBe('request-3');
  });

  it('closes a replaced prompt also when the newer request is over already', () => {
    touch.setTouchPending(numbered(1));
    touch.resolveTouch('request-2');
    expect(shown()).toBe('request-1');
    touch.setTouchPending(numbered(2));
    expect(shown()).toBeUndefined();
    expect(get(touch.touchPending)).toBe(false);
  });

  it('remembers a bounded number of early resolutions, the newest ones', () => {
    const max = touch.MAX_REMEMBERED;
    for (let i = 1; i <= max + 1; i++) touch.resolveTouch(`request-${i}`);

    // The oldest name was dropped to make room, the next one was not.
    touch.setTouchPending(numbered(1));
    expect(shown()).toBe('request-1');
    for (let i = 2; i <= max + 1; i++) {
      touch.setTouchPending(numbered(i));
      expect(shown()).toBeUndefined();
    }
  });

  it('ignores a resolution without a name', () => {
    touch.setTouchPending(numbered(1));
    touch.resolveTouch(undefined);
    touch.resolveTouch('');
    expect(shown()).toBe('request-1');
  });
});
