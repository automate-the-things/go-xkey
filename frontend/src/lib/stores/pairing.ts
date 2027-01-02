import { writable, derived } from 'svelte/store';

export interface AttestCertInfo {
  label: string;
  subject: string;
  issuer: string;
  algorithm: string;
  public_key_fp: string;
  cert_fp: string;
  not_before: string;
  not_after: string;
  is_ca: boolean;
  is_trust_anchor: boolean;
}

export interface DeviceAttestation {
  device_name: string;
  verified: boolean;
  chain_length: number;
  attest_time: string;
  error_message?: string;
  security_level: string;
  boot_state: string;
  boot_hash: string;
  boot_key_hash: string;
  device_locked: boolean;
  key_algorithm: string;
  key_size: number;
  key_purposes: string[];
  key_origin: string;
  attest_version: number;
  keymaster_version: number;
  keymaster_security: string;
  certificates: AttestCertInfo[];
  trust_anchor_subject?: string;
  trust_anchor_fingerprint?: string;
}

export interface AttestationPolicy {
  enabled: boolean;
  boot_hash: string;
  boot_key_hash: string;
  boot_state: string;
  device_locked: boolean;
  min_security_level: string;
  set_at: string;
}

export type PairedDeviceType = 'phone' | 'extension' | 'agent';

export interface PairedDevice {
  name: string;
  address: string;
  paired: string;
  securityLevel: string;
  attestationStatus: string;
  lastAttestation: string | null;
  isDefault: boolean;
  isBackend: boolean;
  attestation: DeviceAttestation | null;
  policy: AttestationPolicy | null;
  type: PairedDeviceType;
  /** The enrollment id of an agent, which AgentService.RemoveAgent takes. */
  agentId?: string;
}

export interface PairingState {
  connected: boolean;
  deviceName: string | null;
  deviceAddress: string | null;
  securityLevel: string | null;
  signalStrength: number | null;
  scanning: boolean;
  devices: PairedDevice[];
  connectedSince: string | null;
}

const initialState: PairingState = {
  connected: false,
  deviceName: null,
  deviceAddress: null,
  securityLevel: null,
  signalStrength: null,
  scanning: false,
  devices: [],
  connectedSince: null,
};

export const pairingState = writable<PairingState>(initialState);

export const isPhoneConnected = derived(pairingState, ($s) => $s.connected);
export const connectedDevice = derived(pairingState, ($s) =>
  $s.connected ? { name: $s.deviceName, address: $s.deviceAddress } : null
);
export const isScanning = derived(pairingState, ($s) => $s.scanning);
export const pairedDevices = derived(pairingState, ($s) => $s.devices);
export const deviceCount = derived(pairingState, ($s) => $s.devices.length);

export function setConnected(name: string, address: string, securityLevel: string): void {
  pairingState.update((s) => ({
    ...s,
    connected: true,
    deviceName: name,
    deviceAddress: address,
    securityLevel,
    connectedSince: new Date().toISOString(),
  }));
}

export function setDisconnected(): void {
  pairingState.update((s) => ({
    ...s,
    connected: false,
    deviceName: null,
    deviceAddress: null,
    securityLevel: null,
    signalStrength: null,
    connectedSince: null,
  }));
}

export function setScanning(value: boolean): void {
  pairingState.update((s) => ({ ...s, scanning: value }));
}

export function setDevices(devices: PairedDevice[]): void {
  pairingState.update((s) => ({ ...s, devices }));
}

export function updateSignalStrength(dbm: number): void {
  pairingState.update((s) => ({ ...s, signalStrength: dbm }));
}

export function addDevice(device: PairedDevice): void {
  pairingState.update((s) => ({
    ...s,
    devices: [...s.devices, device],
  }));
}

/**
 * Identifies one paired device. A browser-extension origin is supplied by
 * the caller and may equal a phone or agent address, so the address alone
 * does not identify a device: the type is part of its identity.
 */
export interface DeviceRef {
  type: PairedDeviceType;
  address: string;
}

/** Returns the store and table key of a device: its type and address. */
export function deviceKey(ref: DeviceRef): string {
  return `${ref.type}:${ref.address}`;
}

function sameDevice(d: DeviceRef, ref: DeviceRef): boolean {
  return d.type === ref.type && d.address === ref.address;
}

let extensionChanges = 0;

/**
 * Counts the extension pairings and removals this process has seen
 * (events and the Pairing view's own unpair). A caller that reads the
 * pairing file compares the count before and after the read: a change in
 * between is newer than the read's snapshot.
 */
export function extensionChangeCount(): number {
  return extensionChanges;
}

/**
 * Adds the device, or replaces the device of the same type already recorded
 * at its address in place: re-pairing must never list one device twice, and
 * never replaces a device of another type.
 */
export function upsertDevice(device: PairedDevice): void {
  if (device.type === 'extension') extensionChanges++;
  pairingState.update((s) => {
    const at = s.devices.findIndex((d) => sameDevice(d, device));
    if (at < 0) {
      return { ...s, devices: [...s.devices, device] };
    }
    const devices = [...s.devices];
    devices[at] = device;
    return { ...s, devices };
  });
}

/**
 * Replaces the rows of one type with a backend's list of that type and
 * keeps every other row: the phone service lists phones only, the agent
 * service enrolled agents only and the pairing service extensions only, so
 * no list says anything about another type's rows.
 */
export function replaceDevicesOfType(type: PairedDeviceType, devices: PairedDevice[]): void {
  pairingState.update((s) => ({
    ...s,
    devices: [...s.devices.filter((d) => d.type !== type), ...devices.map((d) => ({ ...d, type }))],
  }));
}

/** One extension in PairingService.GetExtensionFullStatus's paired_extensions. */
export interface BackendExtensionPairing {
  paired: boolean;
  origin: string;
  paired_at: string;
}

/**
 * Replaces every browser-extension row with the extensions the pairing
 * service reports paired, keeping phones and agents. The pairing file is
 * shared with the xkey CLI, which pairs and unpairs without a GUI event, so
 * the service's list, not the events this process saw, is authoritative.
 */
export function reconcileExtensionDevices(pairings: BackendExtensionPairing[]): void {
  pairingState.update((s) => {
    const known = new Map(s.devices.filter((d) => d.type === 'extension').map((d) => [d.address, d]));
    const extensions = pairings
      .filter((p) => p.paired && p.origin)
      .map((p): PairedDevice => {
        const prev = known.get(p.origin);
        return {
          name: `Extension (${p.origin})`,
          address: p.origin,
          paired: p.paired_at || prev?.paired || '',
          securityLevel: 'browser',
          // Persisted, not a live session: Connected needs a confirmed one.
          attestationStatus: 'paired',
          lastAttestation: prev?.lastAttestation ?? null,
          isDefault: false,
          isBackend: false,
          attestation: null,
          policy: null,
          type: 'extension',
        };
      });
    return { ...s, devices: [...s.devices.filter((d) => d.type !== 'extension'), ...extensions] };
  });
}

/**
 * Removes the browser extension paired from origin, or every paired
 * extension when origin is empty (the backend unpaired them all).
 */
export function removeExtensionDevices(origin: string): void {
  extensionChanges++;
  pairingState.update((s) => ({
    ...s,
    devices: s.devices.filter((d) => d.type !== 'extension' || (origin !== '' && d.address !== origin)),
  }));
}

export function removeDevice(ref: DeviceRef): void {
  if (ref.type === 'extension') extensionChanges++;
  pairingState.update((s) => ({
    ...s,
    devices: s.devices.filter((d) => !sameDevice(d, ref)),
  }));
}

/**
 * Records whether a device is connected. A name alone means a phone: the
 * phone events carry no more, and a device of another type can have the
 * same name.
 */
export function updateDeviceConnection(target: DeviceRef | string, connected: boolean): void {
  pairingState.update((s) => ({
    ...s,
    devices: s.devices.map((d) =>
      (typeof target === 'string' ? d.type === 'phone' && d.name === target : sameDevice(d, target))
        ? { ...d, attestationStatus: connected ? 'connected' : 'disconnected' }
        : d
    ),
  }));
}

export function updateDeviceAttestation(ref: DeviceRef, attestation: DeviceAttestation): void {
  pairingState.update((s) => ({
    ...s,
    devices: s.devices.map((d) =>
      sameDevice(d, ref)
        ? { ...d, attestation, lastAttestation: attestation.attest_time, attestationStatus: attestation.verified ? 'verified' : 'unverified' }
        : d
    ),
  }));
}

export function updateDevicePolicy(ref: DeviceRef, policy: AttestationPolicy | null): void {
  pairingState.update((s) => ({
    ...s,
    devices: s.devices.map((d) =>
      sameDevice(d, ref) ? { ...d, policy } : d
    ),
  }));
}

let backendChanges = 0;

/**
 * Counts the changes of the key backend switch this process has stored. A
 * caller that reads the phone list compares the count before and after the
 * read: a change in between is newer than the list.
 */
export function backendChangeCount(): number {
  return backendChanges;
}

export function updateDeviceBackend(ref: DeviceRef, isBackend: boolean): void {
  backendChanges++;
  pairingState.update((s) => ({
    ...s,
    devices: s.devices.map((d) =>
      sameDevice(d, ref) ? { ...d, isBackend } : d
    ),
  }));
}
