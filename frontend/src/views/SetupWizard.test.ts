import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import SetupWizard from './SetupWizard.svelte';
import { navigateStep, resetWizard, setChoice, setDeploymentMode, wizardChoices } from '$lib/stores/wizard';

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

describe('SetupWizard after a failed run', () => {
  const failed = { success: false, errors: ['save failed'], warnings: [], setup_complete: false };
  const done = { success: true, errors: [], warnings: [], setup_complete: true };

  it('offers Retry for a failed onboarding and keeps the choices', async () => {
    const wizard = Object.assign(installMock(), {
      GetPolicy: vi.fn().mockResolvedValue({}),
      ApplyUserOnboarding: vi.fn().mockResolvedValueOnce(failed).mockResolvedValue(done),
    });
    const complete = vi.fn();
    const view = render(SetupWizard, { props: { mode: 'user_onboarding' }, events: { complete } });
    await waitFor(() => expect(wizard.ProbeEnvironment).toHaveBeenCalled());

    await fireEvent.click(await view.findByRole('button', { name: 'Begin Onboarding' }));
    await fireEvent.input(await view.findByLabelText('Security Officer PIN'), { target: { value: '11223344' } });
    await fireEvent.input(view.getByLabelText('New User PIN'), { target: { value: '55667788' } });
    await fireEvent.input(view.getByLabelText('Confirm User PIN'), { target: { value: '55667788' } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Complete Onboarding' }));

    expect(await view.findByText('save failed')).toBeInTheDocument();
    expect(view.getByRole('heading', { name: 'Onboarding Not Complete' })).toBeInTheDocument();
    expect(view.queryByRole('button', { name: 'Get Started' })).not.toBeInTheDocument();
    await fireEvent.click(view.getByRole('button', { name: 'Retry' }));
    expect(complete).not.toHaveBeenCalled();

    await fireEvent.click(await view.findByRole('button', { name: 'Complete Onboarding' }));
    await waitFor(() => expect(wizard.ApplyUserOnboarding).toHaveBeenCalledTimes(2));
    expect(wizard.ApplyUserOnboarding.mock.calls[1][0]).toMatchObject({ so_pin: '11223344', user_pin: '55667788' });
    await fireEvent.click(await view.findByRole('button', { name: 'Get Started' }));
    expect(complete).toHaveBeenCalledTimes(1);
  });

  it('offers Retry for a failed setup', async () => {
    const wizard = installMock();
    wizard.ApplySetup = vi.fn().mockResolvedValue(failed);
    const view = render(SetupWizard);
    await waitFor(() => expect(wizard.ProbeEnvironment).toHaveBeenCalled());
    setDeploymentMode('personal');
    navigateStep(6);
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Retry' }));
    expect(await view.findByRole('button', { name: 'Apply Setup' })).toBeEnabled();
  });
});

describe('SetupWizard after SO provisioning', () => {
  const failed = { success: false, errors: ['save failed'], warnings: [], setup_complete: false };
  const provisioned = { success: true, errors: [], warnings: [], setup_complete: false };
  const done = { success: true, errors: [], warnings: [], setup_complete: true };

  it('goes on to user onboarding and completes only after it', async () => {
    const wizard = Object.assign(installMock(), {
      GetPolicy: vi.fn().mockResolvedValue({}),
      ApplySOProvisioning: vi.fn().mockResolvedValueOnce(failed).mockResolvedValue(provisioned),
      ApplyUserOnboarding: vi.fn().mockResolvedValue(done),
    });
    const complete = vi.fn();
    const view = render(SetupWizard, { props: { mode: 'so_provisioning' }, events: { complete } });
    await waitFor(() => expect(wizard.ProbeEnvironment).toHaveBeenCalled());
    setDeploymentMode('enterprise');
    setChoice('so_pin', '11223344');
    setChoice('barrier_password', 'storage-password');
    navigateStep(6);

    // A failed run offers only Retry.
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Provisioning' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Retry' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Provisioning' }));

    expect(await view.findByRole('heading', { name: 'Provisioning Complete!' })).toBeInTheDocument();
    expect(view.queryByRole('button', { name: 'Get Started' })).not.toBeInTheDocument();
    await fireEvent.click(view.getByRole('button', { name: 'Continue to User Onboarding' }));
    expect(complete).not.toHaveBeenCalled();
    expect(get(wizardChoices).so_pin).toBe('');
    expect(get(wizardChoices).barrier_password).toBe('');

    await fireEvent.click(await view.findByRole('button', { name: 'Begin Onboarding' }));
    expect(wizard.GetPolicy).toHaveBeenCalled();
    await fireEvent.input(await view.findByLabelText('Security Officer PIN'), { target: { value: '11223344' } });
    await fireEvent.input(view.getByLabelText('New User PIN'), { target: { value: '55667788' } });
    await fireEvent.input(view.getByLabelText('Confirm User PIN'), { target: { value: '55667788' } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Complete Onboarding' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Get Started' }));
    expect(complete).toHaveBeenCalledTimes(1);
  });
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
