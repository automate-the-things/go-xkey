import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { get } from 'svelte/store';
import { setupEventListeners } from './events';
import { authMode } from './auth';
import { bridgeStatus } from './fido2';
import { notificationsState } from './notifications';
import { pairingState, setDisconnected } from './pairing';
import { clearTouchPending, touchPending, touchRequest } from './touch';

type Handler = (data: unknown) => void;

let handlers: Record<string, Handler>;

/** Sends fields the way App.EmitEvent does: as the payload of an event. */
function emit(type: string, payload: unknown): void {
  handlers[type]({ type, payload, time: '2026-01-01T00:00:00Z' });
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

  it('key events unwrap the payload', () => {
    emit('key:created', { id: 'k1', alias: 'signer' });
    emit('key:used', { keyAlias: 'signer', operation: 'sign' });
    emit('key:deleted', { id: 'k1', alias: 'signer' });
    expect(messages()).toEqual(['Key created: signer', 'Key used: signer (sign)', 'Key deleted: signer']);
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

  it('FIDO2 device events carry their fields at the top level', async () => {
    const shown = { operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u' };
    const request = { ...shown, request: 'request-a' };
    handlers['fido2:touch_request'](request);
    expect(get(touchRequest)).toEqual(request);
    handlers['fido2:touch_required'](shown);
    expect(get(touchRequest)).toEqual(request);
    await handlers['fido2:credential_created']({ relying_party: 'Example' });
    expect(messages()).toEqual(['Touch required: Example (login)', 'New credential registered: Example']);
  });

  it('a resolved touch request closes only its own prompt', () => {
    const shown = { operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u' };
    handlers['fido2:touch_request']({ ...shown, request: 'request-a' });
    handlers['fido2:touch_request']({ ...shown, request: 'request-b' });

    handlers['fido2:touch_resolved']({ request: 'request-a', approved: false });
    expect(get(touchRequest)?.request).toBe('request-b');
    expect(get(touchPending)).toBe(true);

    handlers['fido2:touch_resolved']({ request: 'request-b', approved: true });
    expect(get(touchRequest)).toBeNull();
    expect(get(touchPending)).toBe(false);
  });

  it('a touch notice without a request opens no prompt', () => {
    handlers['fido2:touch_required']({ operation: 'login', rp_id: 'example.com', rp_name: 'Example', user_name: 'u' });
    expect(get(touchRequest)).toBeNull();
    expect(get(touchPending)).toBe(false);
    expect(messages()).toEqual(['Touch required: Example (login)']);
  });
});
