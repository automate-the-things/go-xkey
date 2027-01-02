// Tests of the content script. It is a classic script, so each test runs it in
// a fresh context with small stand-ins for the DOM and the chrome API.
// Run with: node --test src/*.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import vm from 'node:vm';

const script = new vm.Script(
  stripTypeScriptTypes(readFileSync(new URL('./content.ts', import.meta.url), 'utf8')),
  { filename: 'content.ts' },
);

// ---------------------------------------------------------------------------
// DOM stand-ins
// ---------------------------------------------------------------------------

/** Match one compound selector: tag, .class, #id, [attribute] and :not(). */
function matchesOne(el: El, selector: string): boolean {
  const parts = selector.match(/:not\([^)]*\)|\[[^\]]*\]|[.#]?[\w-]+/g) ?? [];
  assert.equal(parts.join(''), selector, `the stand-in cannot parse ${selector}`);
  return parts.every((part) => {
    if (part.startsWith(':not(')) return !matchesOne(el, part.slice(5, -1));
    if (part.startsWith('.')) return el.className.split(' ').includes(part.slice(1));
    if (part.startsWith('#')) return el.id === part.slice(1);
    if (!part.startsWith('[')) return el.tag === part;
    const [, name, contains, value] = /^\[([\w-]+)(?:(\*?)="([^"]*)")?\]$/.exec(part)!;
    const actual = el.getAttribute(name);
    if (actual === null || value === undefined) return actual !== null;
    return contains ? actual.includes(value) : actual === value;
  });
}

class El {
  tag: string;
  attributes: Record<string, string>;
  children: El[] = [];
  parentElement: El | null = null;
  shadow: El | null = null;
  style: Record<string, string> = {};
  dataset: Record<string, string> = {};
  events: string[] = [];
  offsetWidth = 100;
  offsetHeight = 20;
  onclick: (() => void) | null = null;
  classList = { contains: (name: string) => this.className.split(' ').includes(name) };
  private text = '';
  private listeners: Record<string, Array<(e: unknown) => unknown>> = {};

  constructor(tag = 'div', attributes: Record<string, string> = {}, ...children: El[]) {
    this.tag = tag;
    this.attributes = { ...attributes };
    this.append(...children);
  }

  get id() { return this.attributes.id ?? ''; }
  set id(value: string) { this.attributes.id = value; }
  get className() { return this.attributes.class ?? ''; }
  set className(value: string) { this.attributes.class = value; }
  get textContent(): string { return this.text + this.children.map((c) => c.textContent).join(' '); }
  set textContent(value: string) { this.text = value; }
  get isConnected(): boolean { return this.tag === 'body' || (this.parentElement?.isConnected ?? false); }

  getAttribute(name: string): string | null { return this.attributes[name] ?? null; }
  append(...children: El[]) { children.forEach((c) => this.appendChild(c)); }
  appendChild(child: El) {
    child.parentElement = this;
    this.children.push(child);
  }
  remove() {
    if (!this.parentElement) return;
    this.parentElement.children = this.parentElement.children.filter((c) => c !== this);
    this.parentElement = null;
  }
  attachShadow() { return (this.shadow = new El('shadow')); }

  /** All elements below this one, in document order. */
  descendants(): El[] { return this.children.flatMap((c) => [c, ...c.descendants()]); }
  matches(selector: string) { return selector.split(',').some((one) => matchesOne(this, one.trim())); }
  closest(selector: string): El | null {
    return this.matches(selector) ? this : (this.parentElement?.closest(selector) ?? null);
  }
  querySelectorAll(selector: string) { return this.descendants().filter((el) => el.matches(selector)); }
  querySelector(selector: string) { return this.querySelectorAll(selector)[0] ?? null; }
  contains(other: El) { return other === this || this.descendants().includes(other); }
  compareDocumentPosition(other: El) {
    let root: El = this;
    while (root.parentElement) root = root.parentElement;
    const all = root.descendants();
    return all.indexOf(other) < all.indexOf(this) ? 2 : 4;
  }
  getBoundingClientRect() { return { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0 }; }

  addEventListener(type: string, listener: (e: unknown) => unknown) {
    (this.listeners[type] ??= []).push(listener);
  }
  removeEventListener(type: string, listener: (e: unknown) => unknown) {
    this.listeners[type] = (this.listeners[type] ?? []).filter((l) => l !== listener);
  }
  fire(type: string, event: Record<string, unknown> = {}) {
    const full = { target: this, preventDefault() {}, stopPropagation() {}, ...event };
    for (const listener of this.listeners[type] ?? []) listener(full);
  }
  dispatchEvent(event: { type: string }) { this.events.push(event.type); }
  focus() {}
}

class Input extends El {
  private current = '';
  constructor(attributes: Record<string, string>, value = '') {
    super('input', attributes);
    this.current = value;
  }
  get type() { return this.attributes.type ?? 'text'; }
  get name() { return this.attributes.name ?? ''; }
  get placeholder() { return this.attributes.placeholder ?? ''; }
  get value() { return this.current; }
  set value(value: string) { this.current = value; }
}

class Form extends El {
  action = '';
  constructor(attributes: Record<string, string>, ...children: El[]) {
    super('form', attributes, ...children);
  }
}

// ---------------------------------------------------------------------------
// A page with the content script
// ---------------------------------------------------------------------------

type Message = Record<string, unknown> & { type: string };
type Background = Record<string, (message: Message) => unknown>;
interface Detected {
  usernameField: El | null;
  passwordField: El | null;
  usernameOnly: boolean;
}

/** Run the content script on a page; `background` answers by message type. */
function openPage(content: El[], background: Background = {}, path = '/') {
  const body = new El('body', {}, ...content);
  const html = new El('html', {}, body);
  const sent: Message[] = [];

  const document = Object.assign(new El('document', {}, html), {
    body,
    title: 'Example Site',
    readyState: 'complete',
    createElement: (tag: string) => new El(tag),
    getElementById: (id: string) => body.descendants().find((el) => el.id === id) ?? null,
  });
  class PageEvent {
    type: string;
    constructor(type: string) { this.type = type; }
  }
  const window = Object.assign(new El('window'), {
    location: { hostname: 'example.com', pathname: path, origin: 'https://example.com' },
    getComputedStyle: () => ({ display: 'block', visibility: 'visible', position: 'static' }),
  });
  const context = vm.createContext({
    document,
    window,
    chrome: {
      runtime: {
        onMessage: { addListener() {} },
        sendMessage: async (message: Message) => {
          // Every page asks this once when it opens; `sent` has the rest.
          if (message.type !== 'pending_offer') sent.push(JSON.parse(JSON.stringify(message)));
          return background[message.type]?.(message);
        },
      },
    },
    console: { ...console, error() {} },
    HTMLInputElement: Input,
    HTMLFormElement: Form,
    Node: { DOCUMENT_POSITION_PRECEDING: 2 },
    Event: PageEvent,
    InputEvent: PageEvent,
    MutationObserver: class { observe() {} },
    // Hints and prompts stay until the test has looked at them.
    setTimeout: () => 0,
    clearTimeout() {},
  });
  script.runInContext(context);

  const banner = (id: string) => document.getElementById(id)?.shadow ?? null;
  return {
    document,
    sent,
    sentTypes: () => sent.map((m) => m.type),
    detectForms: () => vm.runInContext('detectForms()', context) as Detected[],
    detectUsernameOnlyForms: () => vm.runInContext('detectUsernameOnlyForms()', context) as Detected[],
    /** The text of a banner, or null when it is not on the page. */
    text: (id: string) => banner(id)?.textContent ?? null,
    /** The texts of the prompt's buttons. */
    buttons: () => (banner('xkey-save-prompt')?.querySelectorAll('button') ?? []).map((b) => b.textContent),
    async press(label: string) {
      const button = banner('xkey-save-prompt')?.querySelectorAll('button').find((b) => b.textContent === label);
      assert.ok(button, `the prompt has no button ${label}`);
      button.fire('click');
      await settle();
    },
  };
}

/** Let the script handle the answers it waits for. */
const settle = () => new Promise((resolve) => setImmediate(resolve));

/** A login form with its fields. */
function loginForm(username = '', password = '') {
  const user = new Input({ type: 'email', name: 'email' }, username);
  const pass = new Input({ type: 'password', name: 'password' }, password);
  const button = new El('button', { type: 'submit' });
  const form = new Form({}, new El('div', {}, user), new El('div', {}, pass), button);
  return { user, pass, button, form };
}

// ---------------------------------------------------------------------------
// Form detection
// ---------------------------------------------------------------------------

test('finds the username and password of a login form', () => {
  const { form, user, pass } = loginForm();
  const page = openPage([new Input({ type: 'text', name: 'search' }), form]);
  const forms = page.detectForms();
  assert.equal(forms.length, 1);
  assert.equal(forms[0].usernameField, user);
  assert.equal(forms[0].passwordField, pass);
  assert.equal(user.dataset.xkeyIcon, 'true');
  assert.equal(pass.dataset.xkeyIcon, 'true');
});

test('takes a plain text field before the password as the username', () => {
  const field = new Input({ type: 'text', name: 'customer' });
  const page = openPage([new Form({}, field, new Input({ type: 'password' }))]);
  assert.equal(page.detectForms()[0].usernameField, field);
});

test('ignores a hidden password field', () => {
  const { form, pass } = loginForm();
  pass.offsetWidth = pass.offsetHeight = 0;
  assert.equal(openPage([form]).detectForms().length, 0);
});

test('finds a username-only step on a login page, but no search box', () => {
  const user = new Input({ type: 'email', name: 'email' });
  const page = openPage([new Input({ type: 'text', name: 'q' }), user], {}, '/login');
  const forms = page.detectUsernameOnlyForms();
  assert.equal(forms.length, 1);
  assert.equal(forms[0].usernameField, user);

  assert.equal(openPage([new Input({ type: 'text', name: 'q' })], {}, '/login').detectUsernameOnlyForms().length, 0);
});

// ---------------------------------------------------------------------------
// Save and update
// ---------------------------------------------------------------------------

/** Open a page with a filled login form and submit it. */
async function submit(background: Background) {
  const { form, button } = loginForm('alice', 'new');
  const page = openPage([form], background);
  // A real submission raises both events.
  page.document.fire('click', { target: button });
  page.document.fire('submit', { target: form });
  await settle();
  return page;
}

const unknownLogin = () => ({ type: 'check_result', exists: false });
const otherPassword = () => ({ type: 'check_result', exists: true, password_differs: true, existing_id: 'id-1' });

test('offers to save an unknown login, and saves it', async () => {
  const page = await submit({
    check_credential: unknownLogin,
    save_credential: () => ({ type: 'save_result', success: true }),
  });
  assert.deepEqual(page.sent, [
    { type: 'check_credential', domain: 'example.com', username: 'alice', password: 'new' },
  ]);
  assert.deepEqual(page.buttons(), ['Save', 'Never for this site', 'Dismiss']);

  await page.press('Save');
  assert.deepEqual(page.sent[1], {
    type: 'save_credential', domain: 'example.com', username: 'alice', password: 'new', title: 'Example Site',
  });
  assert.equal(page.text('xkey-save-prompt'), null);
  assert.equal(page.text('xkey-message-hint'), null);
});

test('shows no prompt when the stored password is the same', async () => {
  const page = await submit({
    check_credential: () => ({ type: 'check_result', exists: true, password_differs: false, existing_id: 'id-1' }),
  });
  assert.equal(page.text('xkey-save-prompt'), null);
  assert.equal(page.text('xkey-message-hint'), null);
});

test('shows no prompt when the check fails', async () => {
  const page = await submit({ check_credential: () => ({ type: 'error', message: 'ipc: app is locked' }) });
  assert.equal(page.text('xkey-save-prompt'), null);
  assert.equal(page.text('xkey-locked-hint'), null);
});

test('offers to update a different password, and sends the update', async () => {
  const page = await submit({
    check_credential: otherPassword,
    update_credential: () => ({ type: 'save_result', success: true }),
  });
  assert.deepEqual(page.buttons(), ['Update password', 'Never for this site', 'Dismiss']);

  await page.press('Update password');
  assert.deepEqual(page.sent[1], {
    type: 'update_credential', id: 'id-1', domain: 'example.com', username: 'alice', password: 'new',
  });
  assert.equal(page.text('xkey-message-hint'), null);
});

test('dismissing the update changes nothing', async () => {
  const page = await submit({ check_credential: otherPassword });
  await page.press('Dismiss');
  assert.deepEqual(page.sentTypes(), ['check_credential']);
});

test('every answer to the prompt ends the offer for the next page', async () => {
  const background = {
    check_credential: () => ({ type: 'check_result', exists: false, offer_id: 'offer-1' }),
    save_credential: () => ({ type: 'save_result', success: true }),
  };
  for (const label of ['Save', 'Never for this site', 'Dismiss']) {
    const page = await submit(background);
    await page.press(label);
    assert.deepEqual(page.sent.filter((m) => m.type === 'drop_offer'), [{ type: 'drop_offer', offer_id: 'offer-1' }]);
  }
});

/** Open the page that a form post loads, with an offer that waits for it. */
async function nextPage(offer: Record<string, unknown> | undefined, background: Background = {}) {
  const page = openPage([], { pending_offer: () => ({ type: 'pending_offer', offer }), ...background }, '/welcome');
  await settle();
  return page;
}
const waiting = { id: 'offer-1', domain: 'example.com', username: 'alice', expires_in_ms: 50_000 };

test('shows the offer that an earlier page left, and accepts it', async () => {
  const page = await nextPage(waiting, { accept_offer: () => ({ type: 'save_result', success: true }) });
  assert.match(page.text('xkey-save-prompt') ?? '', /Save credentials for alice on example\.com/);
  await page.press('Save');
  assert.deepEqual(page.sent, [{ type: 'accept_offer', offer_id: 'offer-1' }]);
  assert.equal(page.text('xkey-save-prompt'), null);
  assert.equal(page.text('xkey-message-hint'), null);
});

test('shows the update that an earlier page left, and dismisses it', async () => {
  const page = await nextPage({ ...waiting, existing_id: 'id-1' });
  assert.deepEqual(page.buttons(), ['Update password', 'Never for this site', 'Dismiss']);
  await page.press('Dismiss');
  assert.deepEqual(page.sent, [{ type: 'drop_offer', offer_id: 'offer-1' }]);
});

test('says so when the offer of an earlier page has ended', async () => {
  const page = await nextPage(waiting, { accept_offer: () => ({ type: 'error', message: 'The offer has ended' }) });
  await page.press('Save');
  assert.match(page.text('xkey-message-hint') ?? '', /The offer has ended/);
});

test('shows no prompt on a page without an offer', async () => {
  const page = await nextPage(undefined);
  assert.equal(page.text('xkey-save-prompt'), null);
});

test('offers the update when a save finds the login with another password', async () => {
  const page = await submit({
    check_credential: unknownLogin,
    save_credential: () => ({
      type: 'save_result', success: false, exists: true, password_differs: true, existing_id: 'id-1',
    }),
    update_credential: () => ({ type: 'save_result', success: true }),
  });
  await page.press('Save');
  await page.press('Update password');
  assert.deepEqual(page.sentTypes(), ['check_credential', 'save_credential', 'update_credential']);
});

/** The two ways a refusal reaches the content script. */
const refusals: Record<string, (message: string) => unknown> = {
  'an error response': (message) => ({ type: 'error', message }),
  'a rejected promise': (message) => { throw new Error(message); },
};

for (const [how, refuse] of Object.entries(refusals)) {
  test(`shows a refused save as ${how}`, async () => {
    const page = await submit({
      check_credential: unknownLogin,
      save_credential: () => refuse('ipc: site is on the ignored list'),
    });
    await page.press('Save');
    assert.match(page.text('xkey-message-hint')!, /Password not saved.*ignored list/);
  });

  test(`shows a refused update as ${how}`, async () => {
    const page = await submit({
      check_credential: otherPassword,
      update_credential: () => refuse('ipc: login is read-only'),
    });
    await page.press('Update password');
    assert.match(page.text('xkey-message-hint')!, /Password not updated.*read-only/);
  });
}

test('shows a refused save without a known reason, or without an answer', async () => {
  for (const response of [{ type: 'error', message: 'ipc: handler returned error' }, undefined]) {
    const page = await submit({ check_credential: unknownLogin, save_credential: () => response });
    await page.press('Save');
    assert.match(page.text('xkey-message-hint')!, /Password not saved.*could not complete/);
  }
});

test('shows the locked hint for a save while xKey is locked', async () => {
  const page = await submit({
    check_credential: unknownLogin,
    save_credential: () => ({ type: 'error', message: 'ipc: app is locked' }),
  });
  await page.press('Save');
  assert.match(page.text('xkey-locked-hint')!, /locked/);
});

// ---------------------------------------------------------------------------
// Fill
// ---------------------------------------------------------------------------

/** Click the icon in the password field of a page with one stored login. */
async function fill(answer: () => unknown) {
  const { form, user, pass } = loginForm();
  const page = openPage([form], {
    search: () => ({ type: 'credentials', data: [{ id: 'id-1', title: 'Example', username: 'alice' }] }),
    fill: answer,
  });
  pass.parentElement!.querySelector('.xkey-autofill-icon')!.fire('click');
  await settle();
  assert.deepEqual(page.sent, [{ type: 'search', domain: 'example.com' }, { type: 'fill', id: 'id-1' }]);
  assert.equal(page.text('xkey-waiting-host'), null, 'the waiting indicator must be gone');
  return { page, user, pass };
}

test('fills both fields and raises the events that frameworks listen to', async () => {
  const { page, user, pass } = await fill(() => ({
    type: 'fill_result', data: { username: 'alice', password: 'secret' },
  }));
  assert.equal(user.value, 'alice');
  assert.equal(pass.value, 'secret');
  assert.deepEqual(pass.events, ['input', 'change', 'blur']);
  assert.equal(page.text('xkey-message-hint'), null);
});

const refusedFills: Array<[string, string, RegExp]> = [
  ['denied', 'ipc: request was denied', /Not filled.*denied/],
  ['timed-out', 'ipc: approval timed out', /Not filled.*in time/],
  ['unanswered', 'Native host response timeout', /Not filled.*in time/],
  ['rate-limited', 'ipc: too many autofill requests', /Not filled.*Too many requests/],
];
const refusedFillAnswers = {
  ...refusals,
  'a fill_result without data': (message: string) => ({ type: 'fill_result', message }),
};

for (const [name, reason, expected] of refusedFills) {
  for (const [how, refuse] of Object.entries(refusedFillAnswers)) {
    test(`shows a ${name} fill as ${how}`, async () => {
      const { page, pass } = await fill(() => refuse(reason));
      assert.match(page.text('xkey-message-hint')!, expected);
      assert.equal(pass.value, '');
    });
  }
}

test('shows a message for a fill_result without data or reason', async () => {
  const { page } = await fill(() => ({ type: 'fill_result' }));
  assert.match(page.text('xkey-message-hint')!, /Not filled.*could not complete/);
});
