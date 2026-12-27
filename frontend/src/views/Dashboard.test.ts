import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { dashboardRefreshToken } from '$lib/stores/events';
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
