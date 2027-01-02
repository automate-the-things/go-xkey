import { vi } from 'vitest';
import { setupEventListeners } from '$lib/stores/events';
import { setDevices } from '$lib/stores/pairing';
import type { PairedDevice } from '$lib/stores/pairing';
import { notificationsState } from '$lib/stores/notifications';

/**
 * A fake Wails backend and event bus for the Pairing view tests that run as
 * in the desktop app: every service the view's refresh reads, with
 * defaults that list nothing.
 */

type Handler = (data: unknown) => void;
type Mock = ReturnType<typeof vi.fn>;

export interface FakeServices {
  PhoneService: Record<string, Mock>;
  PairingService: Record<string, Mock>;
  AgentService: Record<string, Mock>;
}

let handlers: Record<string, Handler> = {};

/** Delivers a native-host pairing event for origin. */
export function emitExtension(event: 'extension:paired' | 'extension:unpaired', origin: string): void {
  handlers[event]?.({ payload: { origin } });
}

/** Delivers the event that the phone with this name connected. */
export function emitPhoneConnected(name: string, address: string): void {
  handlers['phone:connected']?.({ payload: { device_name: name, address } });
}

export function pairings(origins: string[]) {
  return origins.map((o) => ({ paired: true, origin: o, paired_at: '2026-01-03T00:00:00Z' }));
}

export function fullStatus(origins: string[] | null) {
  return {
    ipc_running: false,
    ipc_socket_path: '',
    manifests: [],
    paired_extensions: origins === null ? null : pairings(origins),
  };
}

/** Installs the event bus and a backend whose reads list extensions at origins. */
export async function installBackend(origins: string[] = []): Promise<FakeServices> {
  handlers = {};
  (window as any).runtime = {
    EventsOn: (event: string, cb: Handler) => {
      handlers[event] = cb;
    },
  };
  setDevices([]);
  notificationsState.set({ items: [] });
  await setupEventListeners();
  const svc: FakeServices = {
    PhoneService: {
      ListDevices: vi.fn(async () => []),
      Connect: vi.fn(async () => null),
      Disconnect: vi.fn(async () => null),
      Unpair: vi.fn(async () => null),
      SetDeviceAsBackend: vi.fn(async () => null),
    },
    PairingService: {
      GetExtensionFullStatus: vi.fn(async () => fullStatus(origins)),
      ListPairedExtensions: vi.fn(async () => pairings(origins)),
      Unpair: vi.fn(async () => null),
    },
    AgentService: {
      ListAgents: vi.fn(async () => []),
    },
  };
  (window as any).go = { services: svc };
  return svc;
}

export function removeBackend(): void {
  delete (window as any).go;
  delete (window as any).runtime;
  setDevices([]);
  notificationsState.set({ items: [] });
  vi.restoreAllMocks();
}

export function agentRow(name: string, address: string): PairedDevice {
  return {
    name,
    address,
    paired: '2026-01-01T00:00:00Z',
    securityLevel: 'mTLS',
    attestationStatus: 'disconnected',
    lastAttestation: null,
    isDefault: false,
    isBackend: false,
    attestation: null,
    policy: null,
    type: 'agent',
  };
}
