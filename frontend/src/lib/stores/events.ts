import { get, writable } from 'svelte/store';
import { pairingState, updateDeviceAttestation, updateDeviceConnection, upsertDevice, removeExtensionDevices } from './pairing';
import type { DeviceAttestation } from './pairing';
import { keysState } from './keys';
import { addBridgeAuthentication, bridgeStatus, setBridgeStatus, setCredentials } from './fido2';
import { addNotification } from './notifications';
import { setTouchPending, resolveTouch } from './touch';
import type { TouchRequestInfo } from './touch';
import { setSetupComplete } from './app';
import { setProgress } from './wizard';
import type { SetupProgressStep } from './wizard';
import type { BridgeAuthentication, FIDO2Credential } from './fido2';
import type { KeyEntry } from './keys';
import { isWailsAvailable, callBackend } from '$lib/api/backend';
import * as wailsRuntimeModule from '../../wailsjs/runtime/runtime';
import type { BackendBridgeStatus, BackendFIDO2Credential, RemoteKeyInfo } from '$lib/api/backend';
import { setAuthMode, setPolicyVerified, setTamperDetected } from './auth';
import type { AuthMode } from '$lib/types/setup';

/** Whether the application is in the process of shutting down. */
export const shuttingDown = writable<boolean>(false);

/** Counter that increments on extension:paired / extension:unpaired events. */
export const extensionPairingChanged = writable<number>(0);

/** Whether the application is locked (global app lock). */
export const appLocked = writable<boolean>(false);

/** What stopped the backend services from starting; empty when they run. */
export const startupError = writable<string>('');

/**
 * Counter incremented whenever the barrier is unsealed or the data directory
 * is (re-)initialized. Views that display barrier-gated data subscribe to this
 * store and reload their content reactively on each increment.
 */
export const dashboardRefreshToken = writable<number>(0);

/**
 * Event listener setup for Wails runtime events.
 *
 * The Wails runtime module (../../wailsjs/runtime/runtime) is auto-generated
 * during the Wails build process. In development without Wails, these listeners
 * are registered as stubs that can be activated when the runtime becomes available.
 */

type EventCallback = (data: unknown) => void;

interface WailsRuntime {
  EventsOn(event: string, callback: EventCallback): void;
}

let wailsRuntime: WailsRuntime | null = null;

function on(event: string, callback: EventCallback): void {
  if (wailsRuntime) {
    wailsRuntime.EventsOn(event, callback);
  } else {
    console.warn(`[events] Cannot register listener for "${event}": Wails runtime not available`);
  }
}

/** Shows the bridge state that the backend reported. */
export function applyBridgeStatus(status: BackendBridgeStatus): void {
  setBridgeStatus({
    ...get(bridgeStatus),
    running: status.running,
    uptime: status.running ? Math.max(0, Date.now() - Date.parse(status.started_at)) : 0,
  });
}

/**
 * Returns the fields of an event. App.EmitEvent sends a whole events.Event
 * ({ type, payload, time }); the FIDO2 and app lock emitters send the fields
 * themselves. An event without a payload gives an object without fields.
 */
function eventPayload<T extends object>(data: unknown): Partial<T> {
  if (typeof data !== 'object' || data === null) return {};
  const fields = 'payload' in data ? data.payload : data;
  return typeof fields === 'object' && fields !== null ? (fields as Partial<T>) : {};
}

/** Reports whether a touch event has both the name and the number of its request. */
function identifiesTouch<T extends { request?: unknown; order?: unknown }>(
  payload: T,
): payload is T & { request: string; order: number } {
  const { request, order } = payload;
  return typeof request === 'string' && request !== '' && Number.isFinite(order);
}

/** The fields of the key events: KeyEventPayload in pkg/gui/events/events.go. */
interface KeyEventPayload {
  key_id: string;
  algorithm: string;
  backend: string;
}

/** The time at which the backend sent an event. */
function eventTime(data: unknown): string {
  const time = (data as { time?: unknown } | null)?.time;
  return typeof time === 'string' ? time : new Date().toISOString();
}

/** Whether an event is about this key; two backends can use the same ID. */
function isKey(key: KeyEntry, event: Partial<KeyEventPayload>): boolean {
  return key.id === event.key_id && key.backend === (event.backend ?? '');
}

function updateKey(event: Partial<KeyEventPayload>, fields: Partial<KeyEntry>): void {
  keysState.update((s) => ({
    ...s,
    keys: s.keys.map((k) => (isKey(k, event) ? { ...k, ...fields } : k)),
  }));
}

export async function setupEventListeners(): Promise<void> {
  try {
    wailsRuntime = wailsRuntimeModule as unknown as WailsRuntime;
    console.log('[events] Wails runtime loaded, registering event listeners');
  } catch {
    // Wails runtime not available (development mode outside Wails)
    // Event listeners will be no-ops until the runtime is loaded
    wailsRuntime = null;
  }

  on('phone:connected', (data) => {
    const payload = eventPayload<{ device_name: string; address: string }>(data);
    const deviceName = payload.device_name || 'Unknown device';
    pairingState.update((s) => ({
      ...s,
      connected: true,
      deviceName,
      deviceAddress: payload.address || null,
      securityLevel: null,
      connectedSince: new Date().toISOString(),
    }));
    updateDeviceConnection(deviceName, true);
    addNotification('success', `Connected to ${deviceName}`);
  });

  on('phone:disconnected', (_data) => {
    let deviceName: string | null = null;
    pairingState.subscribe((s) => { deviceName = s.deviceName; })();
    if (deviceName) {
      updateDeviceConnection(deviceName, false);
    }
    pairingState.update((s) => ({
      ...s,
      connected: false,
      deviceName: null,
      deviceAddress: null,
      securityLevel: null,
      signalStrength: null,
      connectedSince: null,
    }));
    if (deviceName) {
      addNotification('info', `Disconnected from ${deviceName}`);
    }
  });

  on('key:created', async (data) => {
    const payload = eventPayload<KeyEventPayload>(data);
    if (!payload.key_id) return;
    const key: KeyEntry = {
      id: payload.key_id,
      alias: payload.key_id,
      algorithm: payload.algorithm ?? '',
      backend: payload.backend ?? '',
      keyType: '',
      created: eventTime(data),
      lastUsed: null,
      attestationStatus: '',
    };
    keysState.update((s) => ({ ...s, keys: [...s.keys.filter((k) => !isKey(k, payload)), key] }));
    addNotification('success', `Key created: ${key.alias}`);

    // The event has no key type. The key can be gone again when the list
    // arrives, so this only fills in an entry that is still there.
    const listed = await callBackend<RemoteKeyInfo[]>('KeyService', 'ListKeys', 'local', key.backend);
    const info = listed?.find((k) => k.key_id === key.id);
    if (info) updateKey(payload, { keyType: info.key_type, algorithm: info.algorithm || key.algorithm });
  });

  on('key:deleted', (data) => {
    const payload = eventPayload<KeyEventPayload>(data);
    if (!payload.key_id) return;
    keysState.update((s) => ({ ...s, keys: s.keys.filter((k) => !isKey(k, payload)) }));
    addNotification('info', `Key deleted: ${payload.key_id}`);
  });

  on('key:used', (data) => {
    const payload = eventPayload<KeyEventPayload>(data);
    if (!payload.key_id) return;
    updateKey(payload, { lastUsed: eventTime(data) });
    addNotification('info', `Key used: ${payload.key_id}`);
  });

  // No notification here: the Bridge tab reports the start or stop it asked for.
  on('fido2:bridge_started', (data) => applyBridgeStatus(eventPayload<BackendBridgeStatus>(data) as BackendBridgeStatus));
  on('fido2:bridge_stopped', (data) => applyBridgeStatus(eventPayload<BackendBridgeStatus>(data) as BackendBridgeStatus));

  on('fido2:authentication', (data) => {
    const auth = eventPayload<BridgeAuthentication>(data) as BridgeAuthentication;
    addBridgeAuthentication(auth);
    const statusText = auth.success ? 'successful' : 'failed';
    const type = auth.success ? 'success' : 'error';
    addNotification(type as 'success' | 'error', `Authentication ${statusText}: ${auth.relyingParty}`);
  });

  on('attestation:result', (data) => {
    const evt = data as { type: string; payload: { device_name: string; success: boolean; details: string; attestation?: DeviceAttestation; address?: string }; time: string };
    const payload = evt.payload || data as { device_name: string; success: boolean; details: string; attestation?: DeviceAttestation; address?: string };
    const deviceName = payload.device_name || (data as any).deviceName;
    const success = payload.success ?? (data as any).success;
    const type = success ? 'success' : 'warning';
    addNotification(type as 'success' | 'warning', `Attestation ${success ? 'passed' : 'failed'}: ${deviceName}`);

    // Update the phone store with attestation data if provided
    if (payload.attestation && payload.address) {
      updateDeviceAttestation({ type: 'phone', address: payload.address }, payload.attestation);
    }
  });

  on('settings:changed', (_data) => {
    addNotification('info', 'Settings updated');
  });

  on('server:connected', (data) => {
    const payload = eventPayload<{ protocol: string; address: string; version: string }>(data);
    addNotification('success', `Connected to ${payload.address || 'server'} via ${payload.protocol || 'unknown protocol'}`);
  });

  on('server:disconnected', (_data) => {
    addNotification('info', 'Disconnected from server');
  });

  on('server:error', (data) => {
    const payload = eventPayload<{ message: string; operation: string }>(data);
    addNotification('error', `Server error: ${payload.message || 'unknown error'}`);
  });

  on('fido2:credential_created', async (_data) => {
    // Re-fetch the full credential list from the backend to ensure consistency.
    if (isWailsAvailable()) {
      const creds = await callBackend<BackendFIDO2Credential[]>('FIDO2Service', 'ListCredentials');
      if (creds && creds.length > 0) {
        setCredentials(creds.map((c): FIDO2Credential => ({
          id: c.id,
          relyingPartyId: c.relying_party_id,
          relyingPartyName: c.relying_party,
          userName: c.user_name,
          userDisplayName: c.user_display_name,
          algorithm: c.algorithm || '',
          keyType: c.key_type || '',
          credProtect: c.cred_protect || 0,
          backendType: c.backend_type || 'software',
          useCount: c.use_count || 0,
          discoverable: c.discoverable ?? false,
          created: c.created_at,
          lastUsed: c.last_used || null,
        })));
      }
    }
    const payload = eventPayload<{ relying_party: string }>(_data);
    const rpName = payload.relying_party || 'Unknown';
    addNotification('success', `New credential registered: ${rpName}`);
  });

  on('fido2:touch_request', (data) => {
    const payload = eventPayload<TouchRequestInfo>(data);
    // No name: the request was settled before its prompt could be shown.
    if (identifiesTouch(payload)) setTouchPending(payload as TouchRequestInfo);
  });

  on('fido2:touch_required', (data) => {
    const payload = eventPayload<TouchRequestInfo>(data) as TouchRequestInfo;
    addNotification('warning', `Touch required: ${payload.rp_name || payload.rp_id} (${payload.operation})`);
  });

  // The event of an old request can arrive after the prompt of a new one, and
  // before its own fido2:touch_request; the touch store handles both.
  on('fido2:touch_resolved', (data) => {
    const payload = eventPayload<{ request: string; order: number; approved: boolean }>(data);
    if (identifiesTouch(payload)) resolveTouch(payload.order);
  });

  on('setup:progress', (data) => {
    const evt = data as { payload?: SetupProgressStep } & SetupProgressStep;
    const payload = evt.payload || evt;
    setProgress(payload);
  });

  on('setup:completed', (_data) => {
    setSetupComplete(true);
    addNotification('success', 'Setup wizard completed successfully');
  });

  on('setup:skipped', (_data) => {
    addNotification('info', 'Setup wizard skipped');
  });

  on('policy:violation', (data) => {
    const evt = data as { type: string; payload: { device_name: string; mismatches: Record<string, string>; message: string }; time: string };
    const payload = evt.payload || data as { device_name: string; mismatches: Record<string, string>; message: string };
    const deviceName = payload.device_name || 'Unknown device';
    const message = payload.message || 'Attestation policy violation';
    const mismatches = payload.mismatches || {};

    const details = Object.entries(mismatches)
      .map(([field, desc]) => `${field}: ${desc}`)
      .join('; ');

    const fullMessage = details
      ? `${message} (${deviceName}) — ${details}`
      : `${message} (${deviceName})`;

    addNotification('error', fullMessage);
  });

  on('auth:mode_changed', (data) => {
    const payload = eventPayload<{ mode: string }>(data);
    setAuthMode(payload.mode as AuthMode);
  });

  on('policy:tamper_detected', (data) => {
    const payload = eventPayload<{ changed_fields: string[] }>(data);
    setTamperDetected(true);
    const fieldList = payload.changed_fields?.join(', ') || 'unknown fields';
    addNotification('error', `Policy tamper detected: ${fieldList}`);
  });

  on('browser:trust_not_updated', (data) => {
    const payload = eventPayload<{ message: string }>(data);
    addNotification('warning', payload.message || 'A browser may not trust the certificates in your trust store.');
  });

  on('setup:so_provisioned', (_data) => {
    addNotification('success', 'SO provisioning completed');
  });

  on('setup:user_onboarded', (_data) => {
    setSetupComplete(true);
    addNotification('success', 'User onboarding completed');
  });

  on('app:shutting_down', () => {
    shuttingDown.set(true);
  });

  on('app:locked', () => {
    appLocked.set(true);
  });

  on('app:unlocked', () => {
    appLocked.set(false);
  });

  on('extension:paired', (data) => {
    const payload = data as { payload?: { origin?: string } } & { origin?: string };
    const origin = payload.payload?.origin || payload.origin || '';
    // One record per origin: pairing the same extension again replaces it.
    upsertDevice({
      name: `Extension (${origin || 'unknown'})`,
      address: origin || 'extension',
      paired: new Date().toISOString(),
      securityLevel: 'browser',
      attestationStatus: 'paired',
      lastAttestation: null,
      isDefault: false,
      isBackend: false,
      attestation: null,
      policy: null,
      type: 'extension',
    });
    extensionPairingChanged.update((n) => n + 1);
    addNotification('success', `Extension paired: ${origin}`);
  });

  on('extension:unpaired', (data) => {
    const payload = (data ?? {}) as { payload?: { origin?: string } } & { origin?: string };
    removeExtensionDevices(payload.payload?.origin || payload.origin || '');
    extensionPairingChanged.update((n) => n + 1);
    addNotification('info', 'Extension unpaired');
  });

  // The Go side emits events.Event: { type, payload: { error }, time }.
  // An empty error says that the services started after all.
  on('error', (data) => {
    const event = data as { payload?: { error?: string } } | null;
    startupError.set(event?.payload?.error ?? '');
  });

  on('barrier:unlocked', () => {
    dashboardRefreshToken.update((n) => n + 1);
    addNotification('success', 'Barrier unsealed — data accessible');
  });

  on('storage:data_dir_initialized', () => {
    dashboardRefreshToken.update((n) => n + 1);
  });
}
