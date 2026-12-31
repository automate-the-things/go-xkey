import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { dashboardRefreshToken } from '$lib/stores/events';
import { notifications, notificationsState } from '$lib/stores/notifications';
import Dashboard from './Dashboard.svelte';

const sealed = {
  initialized: true, sealed: true, strategy: 'tpm2', strategy_label: 'TPM 2.0', hardware_backed: true,
  data_dir: '/data', root_key_entry: 'barrier/root_key',
};
const unsealed = { ...sealed, sealed: false };

function installMock(info: Record<string, unknown>) {
  const barrier = {
    GetSealInfo: vi.fn().mockResolvedValue(info),
    Unseal: vi.fn().mockResolvedValue(undefined),
  };
  (window as any).go = {
    services: {
      AppService: { GetStatus: vi.fn().mockResolvedValue({ version: '1.0.0', mode: 'standalone' }) },
      AuditService: { GetEntries: vi.fn().mockResolvedValue([]) },
      BarrierService: barrier,
    },
  };
  return barrier;
}

/** Refreshes the Dashboard as a backend event does, and waits for the load to end. */
async function refresh(): Promise<void> {
  const entries = (window as any).go.services.AuditService.GetEntries;
  const before = entries.mock.calls.length;
  dashboardRefreshToken.update((n) => n + 1);
  await waitFor(() => expect(entries.mock.calls.length).toBeGreaterThan(before));
}

afterEach(() => {
  cleanup();
  dashboardRefreshToken.set(0);
  delete (window as any).go;
});

describe('Dashboard unseal dialog', () => {
  it('opens for a sealed barrier and unseals with its strategy ID', async () => {
    const barrier = installMock(sealed);
    const view = render(Dashboard);
    await view.findByRole('dialog');

    barrier.GetSealInfo.mockResolvedValue(unsealed);
    await fireEvent.input(document.querySelector('input[type="password"]') as HTMLInputElement,
      { target: { value: 'barrier secret' } });
    await fireEvent.click(view.getByRole('button', { name: 'Unseal' }));
    await waitFor(() => expect(barrier.Unseal).toHaveBeenCalledWith('barrier secret', 'tpm2'));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it.each([
    ['unsealed', unsealed, 'Unsealed'],
    ['uninitialized', { ...sealed, initialized: false, sealed: false }, 'Not Configured'],
    ['uninitialized but reported sealed', { ...sealed, initialized: false }, 'Not Configured'],
  ])('stays closed for a barrier that is %s', async (_state, info, card) => {
    installMock(info);
    const view = render(Dashboard);
    await view.findByText(card);
    expect(view.queryByRole('dialog')).not.toBeInTheDocument();
    expect(view.queryByRole('button', { name: 'Unseal barrier' })).not.toBeInTheDocument();
  });

  it.each(['Cancel', 'Close dialog'])('stays closed on a refresh after %s, until the user opens it', async (button) => {
    installMock(sealed);
    const view = render(Dashboard);
    await view.findByRole('dialog');
    await fireEvent.click(view.getByRole('button', { name: button }));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());

    await refresh();
    expect(view.queryByRole('dialog')).not.toBeInTheDocument();

    await fireEvent.click(view.getByRole('button', { name: 'Unseal barrier' }));
    expect(view.getByRole('dialog')).toBeInTheDocument();
  });

  it('closes when a refresh finds the barrier unsealed', async () => {
    const barrier = installMock(sealed);
    const view = render(Dashboard);
    await view.findByRole('dialog');
    barrier.GetSealInfo.mockResolvedValue(unsealed);
    await refresh();
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('ignores the answer of a load that a newer one replaced', async () => {
    const barrier = installMock(unsealed);
    let answerFirst: (info: unknown) => void = () => {};
    barrier.GetSealInfo.mockReturnValueOnce(new Promise((resolve) => { answerFirst = resolve; }));
    const view = render(Dashboard);
    await refresh();
    answerFirst(sealed);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(view.queryByRole('dialog')).not.toBeInTheDocument();
    expect(view.getByText('Unsealed')).toBeInTheDocument();
  });
});

describe('Dashboard recent activity', () => {
  const refusal = 'admin_service: audit read refused (no authorizer)';
  const reason = 'xKey is locked, or its local service has not started.';
  const entry = {
    timestamp: '2026-01-01T00:00:00Z', operation: 'sign', backend: 'tpm2', key_id: 'k', device_name: '',
    device_id: '', success: true,
  };

  /** Installs the backend and returns its audit read. */
  function installAudit() {
    installMock(unsealed);
    return (window as any).go.services.AuditService.GetEntries;
  }

  it('says why the read was refused, in place of the empty state', async () => {
    // An earlier test can leave a notification behind.
    notificationsState.set({ items: [] });
    installAudit().mockRejectedValue(refusal);
    const view = render(Dashboard);
    expect(await view.findByText('Audit log unavailable')).toBeInTheDocument();
    expect(view.getByText(reason)).toBeInTheDocument();
    expect(view.queryByText('No recent activity')).not.toBeInTheDocument();
    expect(get(notifications)).toEqual([]);
  });

  it('reports a failure without a text', async () => {
    installAudit().mockRejectedValue('');
    const view = render(Dashboard);
    expect(await view.findByText('Audit log unavailable')).toBeInTheDocument();
    expect(view.getByText('The audit log could not be read.')).toBeInTheDocument();
  });

  it.each([['an empty list', []], ['null', null]])('shows the empty state only after a read that gives %s', async (_name, entries) => {
    let answer: (entries: unknown) => void = () => {};
    const read = installAudit().mockReturnValue(new Promise((resolve) => { answer = resolve; }));
    const view = render(Dashboard);
    await waitFor(() => expect(read).toHaveBeenCalled());
    expect(view.queryByText('No recent activity')).not.toBeInTheDocument();
    answer(entries);
    expect(await view.findByText('No recent activity')).toBeInTheDocument();
    expect(view.queryByText('Audit log unavailable')).not.toBeInTheDocument();
  });

  it('reads again on a refresh after a refusal and shows the entries', async () => {
    const read = installAudit().mockRejectedValueOnce(refusal).mockResolvedValue([entry]);
    const view = render(Dashboard);
    await view.findByText('Audit log unavailable');
    await refresh();
    expect(await view.findByText('sign on tpm2')).toBeInTheDocument();
    expect(view.queryByText('Audit log unavailable')).not.toBeInTheDocument();
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('removes the entries when a refresh is refused', async () => {
    installAudit().mockResolvedValueOnce([entry]).mockRejectedValue(refusal);
    const view = render(Dashboard);
    await view.findByText('sign on tpm2');
    await refresh();
    expect(await view.findByText('Audit log unavailable')).toBeInTheDocument();
    expect(view.queryByText('sign on tpm2')).not.toBeInTheDocument();
  });

  it('ignores a refusal that ends after a newer read', async () => {
    let refuseFirst: (error: unknown) => void = () => {};
    const read = installAudit()
      .mockReturnValueOnce(new Promise((_resolve, reject) => { refuseFirst = reject; }))
      .mockResolvedValue([entry]);
    const view = render(Dashboard);
    await waitFor(() => expect(read).toHaveBeenCalled());
    await refresh();
    await view.findByText('sign on tpm2');
    refuseFirst(refusal);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(view.getByText('sign on tpm2')).toBeInTheDocument();
    expect(view.queryByText('Audit log unavailable')).not.toBeInTheDocument();
  });
});
