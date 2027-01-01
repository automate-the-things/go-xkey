import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup, fireEvent, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import Pairing from './Pairing.svelte';
import { pairedDevices, setDevices } from '$lib/stores/pairing';
import { installBackend, removeBackend, agentRow, type FakeServices } from './pairingHarness';

/**
 * The phone service lists the phones in devices.yaml and nothing else, so
 * its list says nothing about enrolled agents: they come from the agent
 * service, and each list replaces only its own rows.
 */
describe('Pairing view on a desktop with an enrolled agent', () => {
  const enrolled = {
    id: 'agent-1',
    name: 'build-01',
    address: '10.0.0.5:8443',
    certificate_fingerprint: 'ab:cd',
    enrolled_at: '2026-01-01T00:00:00Z',
    last_seen: '2026-01-02T00:00:00Z',
    status: 'active',
    connected: false,
  };
  let svc: FakeServices;

  beforeEach(async () => {
    svc = await installBackend();
  });

  afterEach(() => {
    cleanup();
    removeBackend();
  });

  function agents() {
    return get(pairedDevices).filter((d) => d.type === 'agent');
  }

  it('lists the agent when no phone is paired', async () => {
    svc.AgentService.ListAgents = vi.fn(async () => [enrolled]);
    const view = render(Pairing);

    await vi.waitFor(() => expect(view.getByText('build-01')).toBeInTheDocument());
    expect(agents().map((d) => d.address)).toEqual(['10.0.0.5:8443']);
  });

  it('keeps a listed agent when the phone list is empty', async () => {
    setDevices([agentRow('build-01', '10.0.0.5:8443')]);
    svc.AgentService.ListAgents = vi.fn(async () => [enrolled]);
    render(Pairing);

    await vi.waitFor(() => expect(svc.PhoneService.ListDevices).toHaveBeenCalled());
    await vi.waitFor(() => expect(svc.AgentService.ListAgents).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(agents()).toHaveLength(1);
  });

  it('keeps the listed agents when the agent list cannot be read', async () => {
    setDevices([agentRow('build-01', '10.0.0.5:8443')]);
    svc.AgentService.ListAgents = vi.fn(async () => {
      throw new Error('agent: failed to list agents');
    });
    render(Pairing);

    await vi.waitFor(() => expect(svc.AgentService.ListAgents).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(agents()).toHaveLength(1);
  });

  it('lists every phone record as a phone', async () => {
    svc.PhoneService.ListDevices = vi.fn(async () => [{
      name: 'Pixel', address: 'AA:BB:CC:DD:EE:FF', security_level: 'TEE',
      paired_at: '2026-01-01T00:00:00Z', last_seen: '2026-01-02T00:00:00Z',
      connected: false, is_backend: false, type: 'agent',
    }]);
    const view = render(Pairing);

    await vi.waitFor(() => expect(view.getByText('Pixel')).toBeInTheDocument());
    expect(get(pairedDevices).find((d) => d.name === 'Pixel')?.type).toBe('phone');
  });

  it('removes an agent through the agent service and offers it no phone action', async () => {
    svc.AgentService.ListAgents = vi.fn(async () => [enrolled]);
    svc.AgentService.RemoveAgent = vi.fn(async () => null);
    const view = render(Pairing);
    await vi.waitFor(() => expect(view.getByText('build-01')).toBeInTheDocument());
    const row = view.getByText('build-01').closest('tr') as HTMLElement;
    await fireEvent.click(within(row).getByLabelText('Actions'));

    expect(within(row).queryByText('Connect')).not.toBeInTheDocument();
    expect(within(row).queryByText('Attest')).not.toBeInTheDocument();
    await fireEvent.click(within(row).getByText('Unpair'));

    await vi.waitFor(() => expect(svc.AgentService.RemoveAgent).toHaveBeenCalledWith('agent-1'));
    expect(svc.PhoneService.Unpair).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(agents()).toHaveLength(0));
  });

  it('connects and disconnects a phone without a change to the agent of the same name', async () => {
    svc.AgentService.ListAgents = vi.fn(async () => [enrolled]);
    svc.PhoneService.ListDevices = vi.fn(async () => [{
      name: 'build-01', address: 'AA:BB:CC:DD:EE:FF', security_level: 'TEE',
      paired_at: '2026-01-01T00:00:00Z', last_seen: '2026-01-02T00:00:00Z',
      connected: false, is_backend: false,
    }]);
    const view = render(Pairing);
    await vi.waitFor(() => expect(view.getAllByText('build-01')).toHaveLength(2));
    const status = (type: string) => get(pairedDevices).find((d) => d.type === type)?.attestationStatus;

    // Opens the menu of each row until it finds the one with the phone action.
    async function choose(action: string): Promise<void> {
      for (const button of view.getAllByLabelText('Actions')) {
        await fireEvent.click(button);
        const item = view.queryByText(action);
        if (item) {
          await fireEvent.click(item);
          return;
        }
      }
      throw new Error(`no row offers ${action}`);
    }

    await choose('Connect');
    await vi.waitFor(() => expect(status('phone')).toBe('connected'));
    expect(status('agent')).toBe('disconnected');

    setDevices(get(pairedDevices).map((d) => ({ ...d, attestationStatus: 'connected' })));
    await choose('Disconnect');
    await vi.waitFor(() => expect(status('phone')).toBe('disconnected'));
    expect(status('agent')).toBe('connected');
  });

  it('drops an agent the agent service no longer lists, and a revoked one', async () => {
    setDevices([agentRow('old', '10.0.0.9:8443')]);
    svc.AgentService.ListAgents = vi.fn(async () => [{ ...enrolled, status: 'revoked' }]);
    render(Pairing);

    await vi.waitFor(() => expect(svc.AgentService.ListAgents).toHaveBeenCalled());
    await vi.waitFor(() => expect(agents()).toHaveLength(0));
  });
});
