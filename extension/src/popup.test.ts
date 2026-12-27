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

  dispatch(type: string): void {
    for (const listener of this.listeners[type] ?? []) listener({});
  }

  focus(): void {}
}

class Popup {
  private elements = new Map<string, FakeElement>();
  private timeouts: Array<() => void> = [];
  private intervals = new Map<number, () => void>();
  private nextInterval = 1;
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
    vm.runInNewContext(popupScript, {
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

  // The popup starts again after the pairing and is asked to pair once more.
  await popup.runTimeouts();
  assert.equal(popup.el('pairing-section').style.display, 'block');
  assert.equal(input.disabled, false);
  assert.equal(input.value, '');
});
