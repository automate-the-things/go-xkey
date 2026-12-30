import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import UnsealDialog from './UnsealDialog.svelte';

function installMock() {
  const Unseal = vi.fn().mockResolvedValue(undefined);
  (window as any).go = { services: { BarrierService: { Unseal } } };
  return Unseal;
}

async function typePassword(value: string): Promise<void> {
  const input = document.querySelector('input[type="password"]') as HTMLInputElement;
  await fireEvent.input(input, { target: { value } });
}

afterEach(() => {
  cleanup();
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('UnsealDialog', () => {
  it.each(['passphrase', 'tpm2'])('unseals a %s barrier with the password and the strategy ID', async (strategy) => {
    const Unseal = installMock();
    const view = render(UnsealDialog, { props: { open: true, strategy } });
    await typePassword('barrier secret');
    await fireEvent.click(view.getByRole('button', { name: 'Unseal' }));
    await waitFor(() => expect(Unseal).toHaveBeenCalledTimes(1));
    expect(Unseal).toHaveBeenCalledWith('barrier secret', strategy);
  });

  it('unseals automatically with an empty password and the strategy ID', async () => {
    const Unseal = installMock();
    const view = render(UnsealDialog, { props: { open: true, strategy: 'tpm2' } });
    await fireEvent.click(view.getByRole('switch', { name: 'Auto-unseal with TPM' }));
    await fireEvent.click(view.getByRole('button', { name: 'Unseal' }));
    await waitFor(() => expect(Unseal).toHaveBeenCalledTimes(1));
    expect(Unseal).toHaveBeenCalledWith('', 'tpm2');
  });

  it('shows why the automatic unseal failed and then accepts the password', async () => {
    const Unseal = installMock();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    Unseal.mockRejectedValueOnce(new Error('authorization value mismatch'));
    const view = render(UnsealDialog, { props: { open: true, strategy: 'tpm2' } });
    await fireEvent.click(view.getByRole('switch', { name: 'Auto-unseal with TPM' }));
    await fireEvent.click(view.getByRole('button', { name: 'Unseal' }));
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('authorization value mismatch'));

    await typePassword('barrier secret');
    await fireEvent.click(view.getByRole('button', { name: 'Unseal' }));
    await waitFor(() => expect(Unseal).toHaveBeenLastCalledWith('barrier secret', 'tpm2'));
  });

  it('offers no automatic path for a passphrase barrier', () => {
    installMock();
    const view = render(UnsealDialog, { props: { open: true, strategy: 'passphrase' } });
    expect(view.queryByRole('switch')).not.toBeInTheDocument();
  });
});
