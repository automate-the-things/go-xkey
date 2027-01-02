// Tests of the background worker against a stand-in for the native host.
// Run with: node --test src/*.test.ts

import { beforeEach, mock, test } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { SessionCrypto } from './crypto.ts';

// background.ts imports its modules by the name of the built file.
registerHooks({
  resolve(specifier, context, nextResolve) {
    const inSource = specifier.startsWith('./') && context.parentURL?.endsWith('.ts');
    return nextResolve(inSource ? specifier.replace(/\.js$/, '.ts') : specifier, context);
  },
});

interface AutofillRequest {
  action: string;
  [field: string]: unknown;
}
type Reply = { status: string; error?: string; autofill?: Record<string, unknown> };
type Listener = (message: unknown) => void;

/** What the native host answers, and the requests it got. */
let answer: (request: AutofillRequest) => Reply | Promise<Reply>;
let requests: AutofillRequest[] = [];
/** How many connections the worker opened and closed. */
let opened = 0;
let closed = 0;

/** A native messaging port with a host that answers in order. */
function connectNative() {
  opened++;
  const listeners = new Set<Listener>();
  const send: Listener = (message) => {
    for (const listener of [...listeners]) listener(message);
  };
  let session: SessionCrypto;
  let queue: Promise<void> = Promise.resolve();

  async function receive(message: { type: string; pubkey: string; nonce: number; ciphertext: string }) {
    if (message.type === 'handshake') {
      session = await SessionCrypto.create();
      await session.completeHandshake(message.pubkey);
      send({ type: 'handshake_ok', pubkey: session.getPublicKeyBase64() });
      return;
    }
    const { autofill } = JSON.parse(await session.decrypt(message.nonce, message.ciphertext));
    let reply: Reply;
    if (autofill.action === 'policy') {
      // No session timeout: its timer would keep the test process alive.
      reply = { status: 'ok', autofill: { policy: { session_timeout_sec: 0 } } };
    } else {
      requests.push(autofill);
      reply = await answer(autofill);
    }
    send({ type: 'encrypted', ...(await session.encrypt(JSON.stringify(reply))) });
  }

  return {
    onMessage: {
      addListener: (listener: Listener) => listeners.add(listener),
      removeListener: (listener: Listener) => listeners.delete(listener),
    },
    onDisconnect: { addListener: () => undefined },
    postMessage: (message: never) => {
      queue = queue.then(() => receive(message));
    },
    disconnect: () => closed++,
  };
}

type MessageListener = (message: unknown, sender: unknown, respond: (r: unknown) => void) => boolean;
let onMessage: MessageListener;
type TabListener = (tabId: number, change: { url?: string }) => void;
const tabUpdated: TabListener[] = [];
const tabRemoved: TabListener[] = [];

(globalThis as Record<string, unknown>).chrome = {
  runtime: {
    connectNative,
    getURL: () => 'chrome-extension://test/',
    onMessage: { addListener: (listener: MessageListener) => (onMessage = listener) },
  },
  tabs: {
    onUpdated: { addListener: (listener: TabListener) => tabUpdated.push(listener) },
    onRemoved: { addListener: (listener: TabListener) => tabRemoved.push(listener) },
  },
  windows: { update: async () => undefined },
};
// There is no storage here for an identity; the worker then connects without one.
console.warn = () => undefined;

await import('./background.ts');

/** Send a message the way a content script does. */
function send(message: Record<string, unknown>, sender: object = {}): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    onMessage(message, sender, (response) => resolve(response as Record<string, unknown>));
  });
}

const login = { domain: 'example.com', username: 'alice', password: 'new' };
const stored = { id: 'id-1', title: 'Example', username: 'alice', url: 'https://example.com', has_totp: false };

beforeEach(() => {
  requests = [];
  answer = () => ({ status: 'ok', autofill: {} });
});

test('check_credential does not send a save for an unknown username', async () => {
  answer = () => ({ status: 'ok', autofill: { credentials: [{ ...stored, username: 'bob' }] } });
  assert.deepEqual(await send({ type: 'check_credential', ...login }), { type: 'check_result', exists: false });
  assert.deepEqual(requests, [{ action: 'search', domain: 'example.com' }]);
});

for (const differs of [true, false]) {
  test(`check_credential reports ${differs ? 'a different' : 'the same'} password`, async () => {
    answer = ({ action }) =>
      action === 'search'
        ? { status: 'ok', autofill: { credentials: [stored] } }
        : { status: 'ok', autofill: { exists: true, password_differs: differs || undefined, existing_id: 'id-1' } };
    assert.deepEqual(await send({ type: 'check_credential', ...login }), {
      type: 'check_result',
      exists: true,
      password_differs: differs,
      existing_id: 'id-1',
    });
    assert.deepEqual(requests[1], { action: 'save', ...login });
  });
}

test('save_credential sends the login and reports success', async () => {
  answer = () => ({ status: 'ok', autofill: { saved: true } });
  const result = await send({ type: 'save_credential', ...login, title: 'Example' });
  assert.equal(result.type, 'save_result');
  assert.equal(result.success, true);
  assert.deepEqual(requests, [{ action: 'save', ...login, title: 'Example' }]);
});

test('save_credential is no success when the login exists', async () => {
  answer = () => ({ status: 'ok', autofill: { exists: true, password_differs: true, existing_id: 'id-1' } });
  const result = await send({ type: 'save_credential', ...login, title: 'Example' });
  assert.equal(result.success, false);
  assert.equal(result.exists, true);
  assert.equal(result.password_differs, true);
  assert.equal(result.existing_id, 'id-1');
});

test('update_credential sends the update and reports success', async () => {
  answer = () => ({ status: 'ok', autofill: { updated: true } });
  const result = await send({ type: 'update_credential', id: 'id-1', ...login });
  assert.equal(result.type, 'save_result');
  assert.equal(result.success, true);
  assert.deepEqual(requests, [{ action: 'update', id: 'id-1', ...login }]);
});

for (const message of [
  { type: 'save_credential', ...login, title: 'Example' },
  { type: 'update_credential', id: 'id-1', ...login },
  { type: 'fill', id: 'id-1' },
]) {
  test(`${message.type} passes the reason of a refusal on`, async () => {
    answer = () => ({ status: 'error', error: 'ipc: request was denied' });
    assert.deepEqual(await send(message), { type: 'error', message: 'ipc: request was denied' });
  });
}

test('fill returns the login', async () => {
  answer = () => ({ status: 'ok', autofill: { fill: { username: 'alice', password: 'secret' } } });
  const result = await send({ type: 'fill', id: 'id-1' });
  assert.equal(result.type, 'fill_result');
  assert.deepEqual(result.data, { username: 'alice', password: 'secret' });
  assert.equal(requests[0].action, 'get');
  assert.equal(Buffer.from(requests[0].challenge as string, 'base64').length, 32);
});

test('requests at the same time each get their own answer', async () => {
  answer = ({ action, domain, id }) =>
    action === 'search'
      ? { status: 'ok', autofill: { credentials: [{ ...stored, id: `at ${domain}` }] } }
      : { status: 'ok', autofill: { fill: { username: 'alice', password: `of ${id}` } } };
  const [a, fill, b] = await Promise.all([
    send({ type: 'search', domain: 'a.example' }),
    send({ type: 'fill', id: 'id-1' }),
    send({ type: 'search', domain: 'b.example' }),
  ]);
  assert.equal((a.data as Array<{ id: string }>)[0].id, 'at a.example');
  assert.equal((fill.data as { password: string }).password, 'of id-1');
  assert.equal((b.data as Array<{ id: string }>)[0].id, 'at b.example');
});

/** How long a busy machine may take; less than the 10 s after which the worker gives up on the host. */
const WAIT_LIMIT_MS = 8000;

/**
 * Wait until the worker and the host, which encrypt in the background, got there.
 * It ends by time: how many turns of the event loop the encryption takes depends on the load.
 */
async function until(what: string, condition: () => boolean) {
  // A clock and a wait that the mocked timers of a test do not stop.
  const end = performance.now() + WAIT_LIMIT_MS;
  while (!condition()) {
    assert.ok(performance.now() < end, `this did not happen within ${WAIT_LIMIT_MS} ms: ${what}`);
    await new Promise((resolve) => setImmediate(resolve));
  }
}

test('a late answer never reaches the next request, which gets a new connection', async () => {
  await send({ type: 'status' });
  requests = [];
  const [openedBefore, closedBefore] = [opened, closed];
  let answerLate = () => {};
  answer = ({ domain }) => {
    const reply = { status: 'ok', autofill: { credentials: [{ ...stored, id: `at ${domain}` }] } };
    if (domain !== 'a.example') return reply;
    return new Promise((resolve) => (answerLate = () => resolve(reply)));
  };

  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    const a = send({ type: 'search', domain: 'a.example' });
    const waiting = [send({ type: 'search', domain: 'b.example' }), send({ type: 'search', domain: 'c.example' })];
    await until('the host gets the first search', () => requests.length === 1);
    mock.timers.tick(10_000);
    assert.deepEqual(await a, { type: 'error', message: 'Native host response timeout' });

    answerLate();
    const [b, c] = await Promise.all(waiting);
    assert.equal((b.data as Array<{ id: string }> | undefined)?.[0].id, 'at b.example');
    assert.equal((c.data as Array<{ id: string }> | undefined)?.[0].id, 'at c.example');
    assert.deepEqual([opened - openedBefore, closed - closedBefore], [1, 1]);
  } finally {
    mock.timers.reset();
  }
});

// ---------------------------------------------------------------------------
// The offer that waits for the next page
// ---------------------------------------------------------------------------

/** A page in a tab, as the browser describes it to the worker. */
const pageAt = (origin: string, id = 7) => ({
  frameId: 0, origin, url: `${origin}/page`, tab: { id, title: 'Example Site' },
});
const site = pageAt('https://example.com');
const otherSite = pageAt('https://other.example');
const noOffer = { type: 'pending_offer' };

/** Submit the login on a page of the site, and return the id of the offer. */
async function submitLogin(): Promise<string> {
  const result = await send({ type: 'check_credential', ...login }, site);
  assert.equal(typeof result.offer_id, 'string');
  requests = [];
  return result.offer_id as string;
}

/** Ask for the offer as a new page of the site does. */
async function offerOn(page: object): Promise<Record<string, unknown> | undefined> {
  return (await send({ type: 'pending_offer' }, page)).offer as Record<string, unknown> | undefined;
}

/** No page can still save the login of the offer. */
async function assertGone(id: string) {
  assert.deepEqual(await send({ type: 'pending_offer' }, site), noOffer);
  assert.deepEqual(await send({ type: 'accept_offer', offer_id: id }, site), {
    type: 'error', message: 'The offer has ended',
  });
  assert.deepEqual(requests, []);
}

test('the next page of the site gets the offer without the password, and saves it', async () => {
  const id = await submitLogin();
  for (const listener of tabUpdated) listener(7, { url: 'https://example.com/welcome' });

  const { expires_in_ms: left, ...offer } = (await offerOn(site)) ?? {};
  assert.deepEqual(offer, { id, domain: 'example.com', username: 'alice', existing_id: undefined });
  assert.ok((left as number) > 0 && (left as number) <= 60_000);
  assert.equal(await offerOn(pageAt('https://example.com', 8)), undefined, 'another tab has no offer');

  answer = () => ({ status: 'ok', autofill: { saved: true } });
  assert.equal((await send({ type: 'accept_offer', offer_id: id }, site)).success, true);
  assert.deepEqual(requests, [{ action: 'save', ...login, title: 'Example Site' }]);
  requests = [];
  await assertGone(id);
});

test('a page that loads during the check waits for the offer', async () => {
  let finish = () => {};
  answer = () => new Promise((resolve) => (finish = () => resolve({ status: 'ok', autofill: {} })));
  const check = send({ type: 'check_credential', ...login }, site);
  const offer = offerOn(site);
  await until('the host gets the check', () => requests.length === 1);
  finish();
  const id = (await offer)?.id as string;
  assert.equal(id, (await check).offer_id);
  await send({ type: 'drop_offer', offer_id: id }, site);
  requests = [];
  await assertGone(id);
});

test('an offer to update a password updates it', async () => {
  answer = ({ action }) =>
    action === 'search'
      ? { status: 'ok', autofill: { credentials: [stored] } }
      : { status: 'ok', autofill: { exists: true, password_differs: true, existing_id: 'id-1' } };
  const id = await submitLogin();
  assert.equal((await offerOn(site))?.existing_id, 'id-1');

  answer = () => ({ status: 'ok', autofill: { updated: true } });
  assert.equal((await send({ type: 'accept_offer', offer_id: id }, site)).success, true);
  assert.deepEqual(requests, [{ action: 'update', id: 'id-1', ...login }]);
});

test('a save that finds another password leaves an offer to update it', async () => {
  const id = await submitLogin();
  answer = ({ action }) => ({
    status: 'ok',
    autofill: action === 'save' ? { exists: true, password_differs: true, existing_id: 'id-1' } : { updated: true },
  });
  assert.equal((await send({ type: 'accept_offer', offer_id: id }, site)).existing_id, 'id-1');
  assert.equal((await offerOn(site))?.existing_id, 'id-1');
  assert.equal((await send({ type: 'accept_offer', offer_id: id }, site)).success, true);
  assert.deepEqual(requests.map(({ action }) => action), ['save', 'update']);
});

test('there is no offer when the password is the same or the check fails', async () => {
  answer = ({ action }) =>
    action === 'search'
      ? { status: 'ok', autofill: { credentials: [stored] } }
      : { status: 'ok', autofill: { exists: true, existing_id: 'id-1' } };
  await send({ type: 'check_credential', ...login }, site);
  assert.equal(await offerOn(site), undefined);

  answer = () => ({ status: 'error', error: 'ipc: app is locked' });
  await send({ type: 'check_credential', ...login }, site);
  assert.equal(await offerOn(site), undefined);
});

const endings: Record<string, (id: string) => unknown> = {
  'the user dismisses it': (id) => send({ type: 'drop_offer', offer_id: id }, site),
  'a page of another site asks for it': async () => assert.equal(await offerOn(otherSite), undefined),
  'the tab goes to another site': () => tabUpdated.forEach((f) => f(7, { url: 'https://other.example/' })),
  'the tab goes to a page without a site': () => tabUpdated.forEach((f) => f(7, { url: 'about:blank' })),
  'the tab closes': () => tabRemoved.forEach((f) => f(7, {})),
};
for (const [when, end] of Object.entries(endings)) {
  test(`the offer and its password are gone when ${when}`, async () => {
    const id = await submitLogin();
    await end(id);
    await assertGone(id);
  });
}

test('the offer and its password are gone after a minute', async () => {
  await send({ type: 'status' });
  mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() });
  try {
    const id = await submitLogin();
    mock.timers.tick(59_000);
    assert.equal((await offerOn(site))?.expires_in_ms, 1000);
    mock.timers.tick(1000);
    await assertGone(id);
  } finally {
    mock.timers.reset();
  }
});
