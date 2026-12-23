import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import SetupWizard from './SetupWizard.svelte';
import { navigateStep, resetWizard, setDeploymentMode, wizardChoices } from '$lib/stores/wizard';

/**
 * When a TPM is found, the Data Sealing step always offers a TPM card and a
 * Passphrase card, by the barrier's strategy IDs. A setup that the backend
 * rejects (TPM provisioning failed) shows the error on the summary step and
 * no result screen (#76).
 */

const provisionError =
  'setup_wizard: TPM provisioning failed at step "TPM key provisioning": fake. ' +
  'Setup stopped and wrote no xkey state.';

function installMock(applyReject = false) {
  const wizard = {
    ProbeEnvironment: vi.fn().mockResolvedValue({
      tpm_available: true,
      tpm_device_exists: true,
      luks_available: false,
      platform: 'linux',
      barrier_strategies: [
        { id: 'tpm2', available: true, hardware_backed: true, label: 'TPM 2.0 Hardware' },
        { id: 'passphrase', available: true, hardware_backed: false, label: 'Passphrase (AES-256-GCM)' },
      ],
      available_sealers: [
        { id: 'tpm2', available: true, hardware_backed: true, security_level: 3, label: 'TPM 2.0', description: 'tpm', is_default: true },
        { id: 'software', available: true, hardware_backed: false, security_level: 1, label: 'Software', description: 'sw', is_default: false },
      ],
    }),
    GenerateSetupPINs: vi.fn().mockResolvedValue({ so_pin: '11223344', user_pin: '55667788' }),
    ApplySetup: applyReject
      ? vi.fn().mockRejectedValue(new Error(provisionError))
      : vi.fn().mockResolvedValue({ success: true, errors: [], warnings: [], setup_complete: true }),
    ApplySOProvisioning: vi.fn().mockResolvedValue({ success: true, errors: [], warnings: [], setup_complete: false }),
  };
  (window as any).go = {
    services: {
      SetupWizardService: wizard,
      PINService: { GetPINStatus: vi.fn().mockResolvedValue({ so_pin_supported: true }) },
      ClipboardService: { ClearClipboard: vi.fn().mockResolvedValue(undefined) },
    },
  };
  return wizard;
}

function sealingRadios(container: HTMLElement): HTMLInputElement[] {
  return within(container).getAllByRole('radio') as HTMLInputElement[];
}

afterEach(() => {
  cleanup();
  resetWizard();
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('SetupWizard TPM provisioning', () => {
  it('shows a rejected ApplySetup as an error and no result screen', async () => {
    const wizard = installMock(true);
    const view = render(SetupWizard);
    await waitFor(() => expect(wizard.ProbeEnvironment).toHaveBeenCalled());
    setDeploymentMode('personal');
    navigateStep(6);
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
    expect(await view.findByText(provisionError)).toBeInTheDocument();
    expect(view.queryByText(/Setup Complete/)).not.toBeInTheDocument();
    expect(view.getByRole('button', { name: 'Back' })).toBeEnabled();
  });

  it('sends passphrase after leaving Quick Setup and choosing the Passphrase card', async () => {
    const wizard = installMock();
    const view = render(SetupWizard);
    await waitFor(() => expect(wizard.ProbeEnvironment).toHaveBeenCalled());

    await fireEvent.click(view.getByRole('button', { name: 'Quick Setup' }));
    await waitFor(() => expect(get(wizardChoices).sealer_backend).toBe('tpm2'));
    await fireEvent.click(await view.findByRole('button', { name: 'Back' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Next' }));
    expect(get(wizardChoices).sealer_backend).toBe('');

    setDeploymentMode('personal');
    navigateStep(4);
    const cards = await view.findByTestId('sealing-cards');
    const radios = sealingRadios(cards);
    expect(radios.map(r => r.value)).toEqual(['tpm2', 'passphrase']);
    expect(radios.some(r => r.checked)).toBe(false);
    await fireEvent.click(radios[1]);
    expect(get(wizardChoices).sealer_backend).toBe('passphrase');

    navigateStep(6);
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
    expect(wizard.ApplySetup.mock.calls[0][0]).toMatchObject({ sealer_backend: 'passphrase' });
  });

  it('shows the enterprise barrier password fields with Passphrase', async () => {
    const wizard = installMock();
    const view = render(SetupWizard);
    await waitFor(() => expect(wizard.ProbeEnvironment).toHaveBeenCalled());
    setDeploymentMode('enterprise');
    navigateStep(5);

    const cards = await view.findByTestId('sealing-cards-ent');
    expect(view.queryByTestId('sealing-ent-barrier-password')).not.toBeInTheDocument();
    const radios = sealingRadios(cards);
    expect(radios.map(r => r.value)).toEqual(['tpm2', 'passphrase']);
    await fireEvent.click(radios[1]);
    expect(await view.findByTestId('sealing-ent-barrier-password')).toBeInTheDocument();

    // The Barrier Password step shows its fields too once Passphrase is chosen.
    navigateStep(4);
    await waitFor(() => expect(view.container.querySelector('#wizard-ent-barrier-password')).not.toBeNull());
  });
});
