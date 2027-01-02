// Tests for the popup (run: npm test -- node's test runner with type
// stripping, so they are not part of the extension build). popup.ts is a plain
// script without exports, so each test runs it in a context of its own, with a
// small stand-in for the page, the timers and the background worker.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import vm from 'node:vm';

const popupScript = stripTypeScriptTypes(readFileSync(new URL('./popup.ts', import.meta.url), 'utf8'));

type Message = { type: string; [key: string]: unknown };
type Reply = (msg: Message) => unknown;

class FakeElement {
  style: Record<string, string> = {};
  textContent = '';
  className = '';
  innerHTML = '';
  value = '';
  disabled = false;
  private listeners: Record<string, Array<(event: unknown) => void>> = {};

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const known = (this.listeners[type] ??= []);
    if (!known.includes(listener)) known.push(listener);
  }

  dispatch(type: string, event: unknown = {}): void {
    for (const listener of this.listeners[type] ?? []) listener(event);
  }

  focus(): void {}
}

class Popup {
  private elements = new Map<string, FakeElement>();
  private timeouts: Array<() => void> = [];
  private intervals = new Map<number, () => void>();
  private nextInterval = 1;
  page: vm.Context = {};
  reply: Reply;

  constructor(reply: Reply) {
    this.reply = reply;
  }

  el(id: string): FakeElement {
    let element = this.elements.get(id);
    if (!element) {
      element = new FakeElement();
      this.elements.set(id, element);
    }
    return element;
  }

  // open runs popup.ts, as the browser does when the user opens the popup.
  async open(): Promise<void> {
    this.page = vm.createContext({
      URL,
      document: { getElementById: (id: string) => this.el(id) },
      chrome: {
        tabs: { query: async () => [{ url: 'https://example.com/login' }] },
        runtime: { sendMessage: async (msg: Message) => this.reply(msg) },
      },
      setTimeout: (fn: () => void) => this.timeouts.push(fn),
      setInterval: (fn: () => void) => {
        this.intervals.set(this.nextInterval, fn);
        return this.nextInterval++;
      },
      clearInterval: (id: number) => this.intervals.delete(id),
    });
    vm.runInContext(popupScript, this.page);
    await this.settle();
  }

  async settle(): Promise<void> {
    await new Promise((resolve) => setImmediate(resolve));
  }

  async runTimeouts(): Promise<void> {
    for (const fn of this.timeouts.splice(0)) fn();
    await this.settle();
  }

  // tick runs every active interval once: one second of the popup's clock.
  async tick(): Promise<void> {
    for (const fn of [...this.intervals.values()]) fn();
    await this.settle();
  }

  get activeIntervals(): number {
    return this.intervals.size;
  }
}

test('pairing section enables the input', async () => {
  const popup = new Popup((msg) =>
    msg.type === 'pairing_submit' ? { type: 'pairing_ok' } : { type: 'pairing_status', required: true },
  );
  await popup.open();
  const input = popup.el('pairing-code');

  input.value = '123456';
  popup.el('pairing-submit').dispatch('click');
  await popup.settle();
  assert.equal(input.disabled, true, 'a successful pairing disables the input');
  assert.equal(popup.el('pairing-success').style.display, 'block');

  // The popup starts again after the pairing and is asked to pair once more.
  await popup.runTimeouts();
  assert.equal(popup.el('pairing-section').style.display, 'block');
  assert.equal(popup.el('pairing-success').style.display, 'none');
  assert.equal(input.disabled, false);
  assert.equal(input.value, '');
});

test('one press sends one request after a second start', async () => {
  let locked = false;
  const sent: string[] = [];
  const popup = new Popup((msg) => {
    sent.push(msg.type);
    if (msg.type === 'pairing_submit') return { type: 'pairing_ok' };
    if (msg.type === 'unlock') return { type: 'unlock_result', success: false };
    return locked
      ? { type: 'status_result', data: { available: true, app_locked: true } }
      : { type: 'pairing_status', required: true };
  });
  const count = (type: string): number => sent.filter((name) => name === type).length;
  await popup.open();
  const input = popup.el('pairing-code');

  for (const press of [
    () => input.dispatch('keydown', { key: 'Enter' }),
    () => popup.el('pairing-submit').dispatch('click'),
  ]) {
    sent.length = 0;
    input.value = '123456';
    press();
    await popup.settle();
    assert.equal(count('pairing_submit'), 1);
    await popup.runTimeouts(); // starts the popup again
  }
  sent.length = 0;
  input.value = '123456';
  input.dispatch('keydown', { key: 'Enter' });
  await popup.settle();
  assert.equal(count('pairing_submit'), 1);

  locked = true;
  await popup.runTimeouts();
  popup.el('unlock-pin').value = '0000';
  popup.el('unlock-pin').dispatch('keydown', { key: 'Enter' });
  await popup.settle();
  assert.equal(count('unlock'), 1);
});

const oldCode = { code: '123456', time_left: 1, period: 30, account_id: 'a1', issuer: 'Example' };

// openWithCode opens the popup on a code with one second left; refresh answers
// the request for the next code.
async function openWithCode(refresh: Reply): Promise<Popup> {
  const popup = new Popup((msg) => {
    switch (msg.type) {
      case 'status':
        return { type: 'status_result', data: { available: true, app_locked: false } };
      case 'totp':
        return { type: 'totp_result', data: oldCode };
      case 'totp_by_id':
        return refresh(msg);
      default:
        return { type: 'none' };
    }
  });
  await popup.open();
  assert.equal(popup.el('totp-code').textContent, '123 456');
  assert.equal(popup.activeIntervals, 1);
  return popup;
}

test('failed refresh clears the code', async () => {
  const failures: Reply[] = [
    () => ({ type: 'error', message: 'locked' }),
    () => {
      throw new Error('no connection');
    },
  ];
  for (const refresh of failures) {
    const popup = await openWithCode(refresh);
    await popup.tick();
    assert.equal(popup.el('totp-code').textContent, '');
    assert.equal(popup.el('totp-timer').textContent, 'Could not refresh the code');
    assert.equal(popup.el('totp-copy').disabled, true);
    assert.equal(popup.activeIntervals, 0);
  }
});

test('a late failed refresh leaves the code of another account', async () => {
  let fail: (err: Error) => void = () => {};
  const popup = await openWithCode((msg) =>
    msg.id === 'a1'
      ? new Promise((_, reject) => {
          fail = reject;
        })
      : { type: 'totp_result', data: { ...oldCode, code: '777888', time_left: 20, account_id: 'b2' } },
  );
  await popup.tick();
  await popup.page.handleTOTP('b2');
  fail(new Error('no connection'));
  await popup.settle();
  assert.equal(popup.el('totp-code').textContent, '777 888');
  assert.equal(popup.activeIntervals, 1);
});

test('an expired code is gone while its refresh is open', async () => {
  let requests = 0;
  let answer: (reply: unknown) => void = () => {};
  const popup = await openWithCode(() => {
    requests++;
    return new Promise((resolve) => {
      answer = resolve;
    });
  });
  assert.equal(popup.el('totp-copy').disabled, false);
  for (let second = 0; second < 3; second++) {
    await popup.tick();
    assert.equal(popup.el('totp-code').textContent, '');
    assert.equal(popup.el('totp-timer').textContent, 'Refreshing the code');
    assert.equal(popup.el('totp-copy').disabled, true);
  }
  assert.equal(requests, 1);

  answer({ type: 'totp_result', data: { ...oldCode, code: '654321', time_left: 30 } });
  await popup.settle();
  assert.equal(popup.el('totp-code').textContent, '654 321');
  assert.equal(popup.el('totp-copy').disabled, false);
});

test('a late successful refresh leaves the code of another account', async () => {
  let answer: (reply: unknown) => void = () => {};
  const popup = await openWithCode((msg) =>
    msg.id === 'a1'
      ? new Promise((resolve) => {
          answer = resolve;
        })
      : { type: 'totp_result', data: { ...oldCode, code: '777888', time_left: 20, account_id: 'b2' } },
  );
  await popup.tick();
  await popup.page.handleTOTP('b2');
  answer({ type: 'totp_result', data: { ...oldCode, code: '654321', time_left: 30 } });
  await popup.settle();
  assert.equal(popup.el('totp-code').textContent, '777 888');
  assert.equal(popup.el('totp-timer').textContent, '20s remaining');
  assert.equal(popup.el('totp-copy').disabled, false);
  assert.equal(popup.activeIntervals, 1);
});

test('a refresh does not discard the account chosen before it', async () => {
  let answer: (reply: unknown) => void = () => {};
  const popup = await openWithCode((msg) =>
    msg.id === 'b2'
      ? new Promise((resolve) => {
          answer = resolve;
        })
      : { type: 'totp_result', data: { ...oldCode, code: '654321', time_left: 30 } },
  );
  const chosen = popup.page.handleTOTP('b2');
  await popup.tick();
  assert.equal(popup.el('totp-code').textContent, '654 321');
  answer({ type: 'totp_result', data: { ...oldCode, code: '777888', time_left: 20, account_id: 'b2' } });
  await chosen;
  assert.equal(popup.el('totp-code').textContent, '777 888');
});

test('successful refresh shows the next code', async () => {
  const popup = await openWithCode(() => ({ type: 'totp_result', data: { ...oldCode, code: '654321', time_left: 30 } }));
  await popup.tick();
  assert.equal(popup.el('totp-code').textContent, '654 321');
  assert.equal(popup.el('totp-timer').textContent, '30s remaining');
  assert.equal(popup.activeIntervals, 1);
});
