import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { get } from 'svelte/store';
import { setupEventListeners } from './events';
import { authMode } from './auth';
import { bridgeStatus } from './fido2';
import { keysState, setKeys } from './keys';
import type { KeyEntry } from './keys';
import { notificationsState } from './notifications';
import { pairingState, setDisconnected } from './pairing';
import { clearTouchPending, touchPending, touchRequest } from './touch';
import type { TouchRequestInfo } from './touch';

type Handler = (data: unknown) => unknown;

let handlers: Record<string, Handler>;

/** Sends fields the way App.EmitEvent does: as the payload of an event. */
function emit(type: string, payload: unknown): unknown {
  return handlers[type]({ type, payload, time: '2026-01-01T00:00:00Z' });
}

function messages(): string[] {
  return get(notificationsState).items.map((n) => n.message);
}

beforeEach(() => {
  handlers = {};
  notificationsState.set({ items: [] });
  vi.spyOn(console, 'log').mockImplementation(() => {});
});

afterEach(() => {
  delete (window as any).runtime;
  delete (window as any).go;
  setKeys([]);
  notificationsState.set({ items: [] });
  setDisconnected();
  clearTouchPending();
  vi.restoreAllMocks();
});

describe('setupEventListeners', () => {
  it('setup without the Wails runtime does not reject', async () => {
    // This is the real wrapper module: each of its functions does nothing
    // while window.runtime is missing, so no registration can throw.
    delete (window as any).runtime;
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    await expect(setupEventListeners()).resolves.toBeUndefined();
    // The listeners went to the wrapper, not to the fallback in on().
    expect(warn).not.toHaveBeenCalled();
    expect(handlers).toEqual({});
  });
});

describe('event payloads', () => {
  beforeEach(async () => {
    (window as any).runtime = {
      EventsOn: (event: string, cb: Handler) => { handlers[event] = cb; },
    };
    await setupEventListeners();
  });

  // The numbers never start again in one page, so each touch request takes a new one.
  let order = 100;

  it('server events unwrap the payload', () => {
    emit('server:connected', { protocol: 'grpc', address: 'kms.example.com:443', version: '1' });
    emit('server:error', { message: 'refused', operation: 'health' });
    expect(messages()).toEqual([
      'Connected to kms.example.com:443 via grpc',
      'Server error: refused',
    ]);
  });

  it.each([null, undefined, { type: 'x', payload: null }])('an event without fields shows no undefined (%o)', (data) => {
    handlers['server:connected'](data);
    handlers['server:error'](data);
    handlers['phone:connected'](data);
    handlers['policy:tamper_detected'](data);
    expect(messages()).toEqual([
      'Connected to server via unknown protocol',
      'Server error: unknown error',
      'Connected to Unknown device',
      'Policy tamper detected: unknown fields',
    ]);
  });

  it('phone events name the device', () => {
    emit('phone:connected', { device_name: 'Pixel', address: 'aa:bb' });
    expect(get(pairingState)).toMatchObject({ connected: true, deviceName: 'Pixel', deviceAddress: 'aa:bb' });
    emit('phone:disconnected', { device_name: 'Pixel', reason: 'closed' });
    expect(messages()).toEqual(['Connected to Pixel', 'Disconnected from Pixel']);
  });

  // The payload is KeyEventPayload of pkg/gui/events/events.go.
  const signer = { key_id: 'signer', algorithm: 'ECDSA', backend: 'tpm2' };
  const listedSigner = { key_id: 'signer', key_type: 'EC', algorithm: 'ECDSA-P256', backend: 'tpm2' };
  const installKeys = (listKeys: unknown) => {
    (window as any).go = { services: { KeyService: { ListKeys: listKeys } } };
  };

  it('key events keep the key store', async () => {
    const other: KeyEntry = {
      id: 'signer', alias: 'signer', algorithm: 'RSA', backend: 'software',
      keyType: 'RSA', created: '', lastUsed: null, attestationStatus: '',
    };
    setKeys([other]);
    const listKeys = vi.fn().mockResolvedValue([{ ...listedSigner, key_id: 'x', key_type: 'RSA' }, listedSigner]);
    installKeys(listKeys);

    emit('key:created', signer);
    const created = {
      id: 'signer', alias: 'signer', algorithm: 'ECDSA-P256', backend: 'tpm2', keyType: 'EC',
      created: '2026-01-01T00:00:00Z', lastUsed: null, attestationStatus: '',
    };
    await vi.waitFor(() => expect(get(keysState).keys).toEqual([other, created]));
    expect(listKeys.mock.calls).toEqual([['local', 'tpm2']]);

    emit('key:used', signer);
    expect(get(keysState).keys).toEqual([other, { ...created, lastUsed: '2026-01-01T00:00:00Z' }]);

    emit('key:deleted', signer);
    expect(get(keysState).keys).toEqual([other]);
    expect(messages()).toEqual(['Key created: signer', 'Key used: signer', 'Key deleted: signer']);
  });

  it('a created key is in the store once, also when its list cannot be read', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    installKeys(vi.fn().mockRejectedValue(new Error('no backend')));
    await emit('key:created', signer);
    await emit('key:created', signer);
    expect(get(keysState).keys).toMatchObject([{ id: 'signer', algorithm: 'ECDSA', backend: 'tpm2', keyType: '' }]);
  });

  it('a key that is deleted while its list is read stays deleted', async () => {
    let answer: (keys: unknown) => void = () => {};
    installKeys(vi.fn(() => new Promise((resolve) => { answer = resolve; })));
    const created = emit('key:created', signer);
    emit('key:deleted', signer);
    answer([listedSigner]);
    await created;
    expect(get(keysState).keys).toEqual([]);
  });

  it('a key event without a key changes nothing', () => {
    for (const type of ['key:created', 'key:used', 'key:deleted']) emit(type, null);
    expect(get(keysState).keys).toEqual([]);
    expect(messages()).toEqual([]);
  });

  it('bridge, mode and policy events unwrap the payload', () => {
    const started = new Date(Date.now() - 60_000).toISOString();
    emit('fido2:bridge_started', { running: true, started_at: started, uptime: '1m0s', requests: 0 });
    expect(get(bridgeStatus).running).toBe(true);
    expect(get(bridgeStatus).uptime).toBeGreaterThanOrEqual(60_000);
    emit('fido2:bridge_stopped', { running: false, started_at: '0001-01-01T00:00:00Z', requests: 0 });
    expect(get(bridgeStatus)).toMatchObject({ running: false, uptime: 0 });
    emit('fido2:authentication', { success: true, relyingParty: 'example.com' });
    emit('auth:mode_changed', { mode: 'so_admin' });
    expect(get(authMode)).toBe('so_admin');
    emit('policy:tamper_detected', { changed_fields: ['pin', 'mode'] });
    expect(messages()).toEqual([
      'Authentication successful: example.com',
      'Policy tamper detected: pin, mode',
    ]);
  });

  it('a browser without the certificates gives one warning', () => {
    emit('browser:trust_not_updated', { message: 'This browser may not trust your certificates.' });
    const items = get(notificationsState).items;
    expect(items.map((n) => [n.type, n.message])).toEqual([
      ['warning', 'This browser may not trust your certificates.'],
    ]);
  });

  it.each([null, undefined, { type: 'x', payload: null }])('a browser warning without a message still warns (%o)', (data) => {
    handlers['browser:trust_not_updated'](data);
    const items = get(notificationsState).items;
    expect(items.map((n) => [n.type, n.message])).toEqual([
      ['warning', 'A browser may not trust the certificates in your trust store.'],
    ]);
  });

  it('FIDO2 device events carry their fields at the top level', async () => {
    const shown = { operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u' };
    const request = { ...shown, request: 'request-a', order: ++order };
    handlers['fido2:touch_request'](request);
    expect(get(touchRequest)).toEqual(request);
    handlers['fido2:touch_required'](shown);
    expect(get(touchRequest)).toEqual(request);
    await handlers['fido2:credential_created']({ relying_party: 'Example' });
    expect(messages()).toEqual(['Touch required: Example (login)', 'New credential registered: Example']);
  });

  it('a resolved touch request closes only its own prompt', () => {
    const shown = { operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u' };
    const a = { request: 'request-a', order: ++order };
    const b = { request: 'request-b', order: ++order };
    handlers['fido2:touch_request']({ ...shown, ...a });
    handlers['fido2:touch_request']({ ...shown, ...b });

    handlers['fido2:touch_resolved']({ ...a, approved: false });
    expect(get(touchRequest)?.request).toBe('request-b');
    expect(get(touchPending)).toBe(true);

    handlers['fido2:touch_resolved']({ ...b, approved: true });
    expect(get(touchRequest)).toBeNull();
    expect(get(touchPending)).toBe(false);
  });

  describe('touch events out of order', () => {
    let a: TouchRequestInfo;
    let b: TouchRequestInfo;

    beforeEach(() => {
      const shown = { operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u' };
      a = { ...shown, request: `ordered-${++order}`, order };
      b = { ...shown, rp_id: 'bank.test', request: `ordered-${++order}`, order };
    });

    it.each(['a, b', 'b, a'])('shows the newer request b after the events %s', (sequence) => {
      for (const event of sequence === 'a, b' ? [a, b] : [b, a]) handlers['fido2:touch_request'](event);
      expect(get(touchRequest)).toEqual(b);
      expect(get(touchPending)).toBe(true);
    });

    it('closes the prompt of a when only the resolution of the newer b arrives', () => {
      handlers['fido2:touch_request'](a);
      handlers['fido2:touch_request']({ ...b, request: '', order: 0 });
      expect(get(touchRequest)).toEqual(a);

      handlers['fido2:touch_resolved']({ request: b.request, order: b.order, approved: true });
      expect(get(touchRequest)).toBeNull();
      expect(get(touchPending)).toBe(false);
    });

    it('opens no prompt for a request that was resolved before its event', () => {
      handlers['fido2:touch_resolved']({ request: a.request, order: a.order, approved: false });
      handlers['fido2:touch_request'](a);
      expect(get(touchRequest)).toBeNull();
      expect(get(touchPending)).toBe(false);

      handlers['fido2:touch_request'](b);
      expect(get(touchRequest)).toEqual(b);
      expect(get(touchPending)).toBe(true);
    });

    const incomplete: [string, (event: { request: string; order: number }) => object][] = [
      ['without a number', () => ({ order: undefined })],
      ['with a text as its number', (event) => ({ order: String(event.order) })],
      ['with a number that is none', () => ({ order: NaN })],
      ['without a name', () => ({ request: undefined })],
      ['with an empty name', () => ({ request: '' })],
      ['with a name that is no text', () => ({ request: 7 })],
    ];

    it.each(incomplete)('a request event %s changes nothing', (_, change) => {
      handlers['fido2:touch_request']({ ...b, ...change(b) });
      expect(get(touchRequest)).toBeNull();
      expect(get(touchPending)).toBe(false);

      // The number of b does not count as seen: the older a still opens.
      handlers['fido2:touch_request'](a);
      expect(get(touchRequest)).toEqual(a);
    });

    it.each(incomplete)('an end event %s changes nothing', (_, change) => {
      handlers['fido2:touch_request'](a);
      for (const { request, order: number } of [a, b]) {
        const end = { request, order: number, approved: true };
        handlers['fido2:touch_resolved']({ ...end, ...change(end) });
        expect(get(touchRequest)).toEqual(a);
        expect(get(touchPending)).toBe(true);
      }

      // The number of b does not count as resolved: b still opens.
      handlers['fido2:touch_request'](b);
      expect(get(touchRequest)).toEqual(b);
    });

    it.each([null, undefined, { type: 'x', payload: null }])('touch events without fields change nothing (%o)', (data) => {
      handlers['fido2:touch_request'](a);
      handlers['fido2:touch_request'](data);
      handlers['fido2:touch_resolved'](data);
      expect(get(touchRequest)).toEqual(a);
      expect(get(touchPending)).toBe(true);
    });
  });

  it('a touch notice without a request opens no prompt', () => {
    handlers['fido2:touch_required']({ operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u' });
    expect(get(touchRequest)).toBeNull();
    expect(get(touchPending)).toBe(false);
    expect(messages()).toEqual(['Touch required: Example (login)']);
  });
});
