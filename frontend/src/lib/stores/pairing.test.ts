import { describe, it, expect, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import {
  deviceKey, pairedDevices, setDevices, updateDeviceBackend, backendChangeCount, updateDeviceConnection,
  type PairedDevice, type PairedDeviceType,
} from './pairing';

function row(type: PairedDeviceType, address: string): PairedDevice {
  return {
    name: 'same-name',
    address,
    paired: '2026-01-01T00:00:00Z',
    securityLevel: 'TEE',
    attestationStatus: 'unknown',
    lastAttestation: null,
    isDefault: false,
    isBackend: false,
    attestation: null,
    policy: null,
    type,
  } as PairedDevice;
}

const phone = row('phone', 'AA:BB:CC:DD:EE:FF');
const agent = row('agent', '10.0.0.5:8443');
const extension = row('extension', 'chrome-extension://abc/');

/** The keys of the devices whose field has the value. */
function keysWith(field: 'attestationStatus' | 'isBackend', value: unknown): string[] {
  return get(pairedDevices).filter((d) => d[field] === value).map(deviceKey);
}

describe('updates of one device among devices of the same name', () => {
  beforeEach(() => setDevices([phone, agent, extension]));

  it('changes only the phone for a name alone, as a phone event gives it', () => {
    updateDeviceConnection('same-name', true);
    expect(keysWith('attestationStatus', 'connected')).toEqual([deviceKey(phone)]);

    updateDeviceConnection('same-name', false);
    expect(keysWith('attestationStatus', 'disconnected')).toEqual([deviceKey(phone)]);
  });

  it('changes no phone of another name', () => {
    updateDeviceConnection('other-name', true);
    expect(keysWith('attestationStatus', 'connected')).toEqual([]);
  });

  it('changes only the connection of the device given by type and address', () => {
    updateDeviceConnection(agent, true);
    expect(keysWith('attestationStatus', 'connected')).toEqual([deviceKey(agent)]);
  });

  it('changes only the backend flag of the device given by type and address', () => {
    const before = backendChangeCount();
    updateDeviceBackend(phone, true);
    expect(backendChangeCount()).toBe(before + 1);
    expect(keysWith('isBackend', true)).toEqual([deviceKey(phone)]);
  });
});
