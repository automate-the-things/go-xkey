import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import SetupWizard from './SetupWizard.svelte';
import {
  navigateStep, resetWizard, setChoice, setDeploymentMode, setQuickSetup, wizardChoices, wizardState, wizardStep,
} from '$lib/stores/wizard';
import type { DeploymentMode, EnvironmentProbe, SetupChoices } from '$lib/types/setup';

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

describe('SetupWizard outcomes', () => {
  const failed = { success: false, errors: ['first failure', 'second failure'], warnings: [], setup_complete: false };
  const provisioned = { success: true, errors: [], warnings: [], setup_complete: false };
  const done = { success: true, errors: [], warnings: [], setup_complete: true };

  /** Apply Provisioning on the summary step, with this backend method. */
  async function provision(ApplySOProvisioning: ReturnType<typeof vi.fn>) {
    const wizard = Object.assign(installMock(), { ApplySOProvisioning });
    const complete = vi.fn();
    const view = render(SetupWizard, { props: { mode: 'so_provisioning' }, events: { complete } });
    await waitFor(() => expect(get(wizardState).probe).toBeTruthy());
    setDeploymentMode('enterprise');
    setChoice('so_pin', '11223344');
    navigateStep(6);
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Provisioning' }));
    await waitFor(() => expect(wizard.ApplySOProvisioning).toHaveBeenCalledTimes(1));
    expect(wizard.ApplySOProvisioning.mock.calls[0][0]).toMatchObject({ so_pin: '11223344' });
    return { view, complete };
  }

  /** Complete Onboarding on the last step, with this backend method. */
  async function onboard(ApplyUserOnboarding: ReturnType<typeof vi.fn>) {
    const wizard = Object.assign(installMock(), {
      GetPolicy: vi.fn().mockResolvedValue({}),
      ApplyUserOnboarding,
    });
    const complete = vi.fn();
    const view = render(SetupWizard, { props: { mode: 'user_onboarding' }, events: { complete } });
    await waitFor(() => expect(get(wizardState).probe).toBeTruthy());
    await fireEvent.click(await view.findByRole('button', { name: 'Begin Onboarding' }));
    await fireEvent.input(await view.findByLabelText('Security Officer PIN'), { target: { value: '11223344' } });
    await fireEvent.input(view.getByLabelText('New User PIN'), { target: { value: '55667788' } });
    await fireEvent.input(view.getByLabelText('Confirm User PIN'), { target: { value: '55667788' } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Complete Onboarding' }));
    await waitFor(() => expect(wizard.ApplyUserOnboarding).toHaveBeenCalledTimes(1));
    expect(wizard.ApplyUserOnboarding.mock.calls[0][0]).toMatchObject({ so_pin: '11223344', user_pin: '55667788' });
    return { view, complete };
  }

  it('provisioning: shows completion on success', async () => {
    const { view } = await provision(vi.fn().mockResolvedValue(provisioned));
    expect(await view.findByRole('heading', { name: 'Provisioning Complete!' })).toBeInTheDocument();
    expect(view.getByRole('button', { name: 'Continue to User Onboarding' })).toBeInTheDocument();
    expect(view.queryByRole('heading', { name: 'Errors' })).not.toBeInTheDocument();
  });

  it('provisioning: lists the errors of an unsuccessful result', async () => {
    const { view, complete } = await provision(vi.fn().mockResolvedValue(failed));
    expect(await view.findByRole('heading', { name: 'Provisioning Not Complete' })).toBeInTheDocument();
    expect(view.getByText('first failure')).toBeInTheDocument();
    expect(view.getByText('second failure')).toBeInTheDocument();
    expect(view.queryByRole('button', { name: 'Continue to User Onboarding' })).not.toBeInTheDocument();
    expect(complete).not.toHaveBeenCalled();
  });

  it('provisioning: shows the error of a rejected call', async () => {
    const { view, complete } = await provision(vi.fn().mockRejectedValue(new Error(provisionError)));
    expect(await view.findByText(provisionError)).toBeInTheDocument();
    expect(view.queryByRole('heading', { name: /^Provisioning (Not )?Complete/ })).not.toBeInTheDocument();
    expect(await view.findByRole('button', { name: 'Apply Provisioning' })).toBeEnabled();
    expect(complete).not.toHaveBeenCalled();
  });

  it('onboarding: shows completion on success', async () => {
    const { view, complete } = await onboard(vi.fn().mockResolvedValue(done));
    expect(await view.findByRole('heading', { name: 'Onboarding Complete!' })).toBeInTheDocument();
    expect(view.queryByRole('heading', { name: 'Errors' })).not.toBeInTheDocument();
    await fireEvent.click(view.getByRole('button', { name: 'Get Started' }));
    expect(complete).toHaveBeenCalledTimes(1);
  });

  it('onboarding: lists the errors of an unsuccessful result', async () => {
    const { view, complete } = await onboard(vi.fn().mockResolvedValue(failed));
    expect(await view.findByRole('heading', { name: 'Onboarding Not Complete' })).toBeInTheDocument();
    expect(view.getByText('first failure')).toBeInTheDocument();
    expect(view.getByText('second failure')).toBeInTheDocument();
    expect(view.queryByRole('button', { name: 'Get Started' })).not.toBeInTheDocument();
    expect(complete).not.toHaveBeenCalled();
  });

  it('onboarding: shows the error of a rejected call', async () => {
    const { view, complete } = await onboard(vi.fn().mockRejectedValue(new Error('no connection')));
    expect(await view.findByText('no connection')).toBeInTheDocument();
    expect(view.queryByRole('heading', { name: /^Onboarding (Not )?Complete/ })).not.toBeInTheDocument();
    expect(await view.findByRole('button', { name: 'Complete Onboarding' })).toBeEnabled();
    expect(complete).not.toHaveBeenCalled();
  });
});

describe('SetupWizard Welcome step', () => {
  it('failed skip keeps the wizard open', async () => {
    const wizard = Object.assign(installMock(), {
      SkipSetup: vi.fn().mockRejectedValueOnce(new Error('save failed')).mockResolvedValue(null),
    });
    const complete = vi.fn();
    const view = render(SetupWizard, { events: { complete } });
    await waitFor(() => expect(get(wizardState).probe).toBeTruthy());

    await fireEvent.click(view.getByRole('button', { name: 'Skip Setup' }));
    expect(await view.findByText('save failed')).toBeInTheDocument();
    expect(complete).not.toHaveBeenCalled();
    expect(get(wizardStep)).toBe(1);

    await fireEvent.click(view.getByRole('button', { name: 'Skip Setup' }));
    await waitFor(() => expect(complete).toHaveBeenCalledTimes(1));
    expect(wizard.SkipSetup).toHaveBeenCalledTimes(2);
  });

  it('failed PIN generation stays on the step', async () => {
    const wizard = installMock();
    wizard.GenerateSetupPINs.mockRejectedValueOnce(new Error('no random numbers'));
    const view = render(SetupWizard);
    await waitFor(() => expect(get(wizardState).probe).toBeTruthy());

    await fireEvent.click(view.getByRole('button', { name: 'Quick Setup' }));
    expect(await view.findByText('no random numbers')).toBeInTheDocument();
    expect(get(wizardStep)).toBe(1);
    expect(get(wizardState).isQuickSetup).toBe(false);

    await fireEvent.click(view.getByRole('button', { name: 'Quick Setup' }));
    await waitFor(() => expect(get(wizardStep)).toBe(2));
    expect(get(wizardChoices)).toMatchObject({ so_pin: '11223344', user_pin: '55667788' });
    expect(get(wizardState).error).toBeNull();
  });
});

describe('SetupWizard password confirmations', () => {
  const noHardware: Partial<EnvironmentProbe> = {
    tpm_available: false,
    tpm_device_exists: false,
    barrier_strategies: [
      { id: 'passphrase', available: true, hardware_backed: false, label: 'Passphrase (AES-256-GCM)' },
    ],
  };
  const pins: Partial<SetupChoices> = { so_pin: '11223344', user_pin: '55667788' };
  const luks: Partial<SetupChoices> = { storage_type: 'luks', enable_storage: true };
  const ownMaster: Partial<SetupChoices> = {
    ...pins, password_store_mode: 'aes_software', use_user_pin_as_master: false, enable_master_password: true,
  };

  /** Render the wizard on one step, with these choices already made. */
  async function openStep(
    mode: DeploymentMode, step: number, choices: Partial<SetupChoices>, probe: Partial<EnvironmentProbe> = {},
  ) {
    const wizard = installMock();
    const found = await wizard.ProbeEnvironment();
    wizard.ProbeEnvironment = vi.fn().mockResolvedValue({ ...found, ...probe });
    const view = render(SetupWizard);
    await waitFor(() => expect(get(wizardState).probe).toBeTruthy());
    setDeploymentMode(mode);
    wizardState.update((s) => ({ ...s, choices: { ...s.choices, ...choices } }));
    navigateStep(step);
    await view.findByRole('button', { name: 'Back' });

    const type = async (id: string, value: string) => {
      const field = view.container.querySelector(`#${id}`);
      expect(field, id).not.toBeNull();
      await fireEvent.input(field as HTMLInputElement, { target: { value } });
    };
    if (mode === 'personal' && step === 4) {
      await type('wizard-so-pin-confirm', '11223344');
      await type('wizard-user-pin-confirm', '55667788');
    }
    const next = () => fireEvent.click(view.getByRole('button', { name: 'Next' }));
    return { wizard, view, type, next };
  }

  const fields: {
    name: string; mode: DeploymentMode; step: number; choices: Partial<SetupChoices>;
    probe?: Partial<EnvironmentProbe>; id: string; confirmId: string; message: string;
  }[] = [
    {
      name: 'personal LUKS passphrase', mode: 'personal', step: 5, choices: luks,
      id: 'wizard-storage-passphrase', confirmId: 'wizard-storage-confirm',
      message: 'Please confirm your LUKS passphrase',
    },
    {
      name: 'enterprise LUKS passphrase', mode: 'enterprise', step: 4, choices: luks,
      id: 'wizard-ent-storage-passphrase', confirmId: 'wizard-ent-storage-confirm',
      message: 'Please confirm your LUKS passphrase',
    },
    {
      name: 'master password', mode: 'personal', step: 4, choices: ownMaster,
      id: 'wizard-master-password', confirmId: 'wizard-master-confirm',
      message: 'Please confirm your master password',
    },
    {
      name: 'personal encryption password', mode: 'personal', step: 5,
      choices: { use_user_pin_as_master: false }, probe: noHardware,
      id: 'wizard-barrier-password', confirmId: 'wizard-barrier-confirm',
      message: 'Please confirm your encryption password',
    },
    {
      name: 'enterprise encryption password', mode: 'enterprise', step: 4, choices: {}, probe: noHardware,
      id: 'wizard-ent-barrier-password', confirmId: 'wizard-ent-barrier-confirm',
      message: 'Please confirm your encryption password',
    },
    {
      name: 'enterprise encryption password on the TPM step', mode: 'enterprise', step: 5,
      choices: { sealer_backend: 'passphrase' },
      id: 'wizard-ent-sealing-barrier-password', confirmId: 'wizard-ent-sealing-barrier-confirm',
      message: 'Please confirm your encryption password',
    },
  ];

  it.each(fields)('Next waits for the confirmation of the $name', async (field) => {
    const { wizard, view, type, next } = await openStep(field.mode, field.step, field.choices, field.probe);
    await type(field.id, 'correct-password');

    // The confirmation is empty.
    await next();
    expect(get(wizardStep)).toBe(field.step);
    expect(view.getByText(field.message)).toBeInTheDocument();

    // The confirmation differs.
    await type(field.confirmId, 'other-password');
    expect(view.queryByText(field.message)).not.toBeInTheDocument();
    await next();
    expect(get(wizardStep)).toBe(field.step);
    expect(view.getByText(field.message)).toBeInTheDocument();
    expect(wizard.ApplySetup).not.toHaveBeenCalled();

    await type(field.confirmId, 'correct-password');
    await next();
    expect(get(wizardStep)).toBe(field.step + 1);
  });

  it('forgets the refusal when the user goes back', async () => {
    const { view, type, next } = await openStep('enterprise', 5, { sealer_backend: 'passphrase' });
    await type('wizard-ent-sealing-barrier-password', 'correct-password');
    await next();
    await fireEvent.click(view.getByRole('button', { name: 'Back' }));
    expect(get(wizardStep)).toBe(4);
    expect(view.queryByText('Please confirm your encryption password')).not.toBeInTheDocument();
  });

  it.each([
    { name: 'LUKS passphrase', choices: { ...luks, storage_passphrase: 'typed' }, probe: {}, message: 'Please confirm your LUKS passphrase' },
    { name: 'master password', choices: { ...ownMaster, master_password: 'typed' }, probe: {}, message: 'Please confirm your master password' },
    {
      name: 'encryption password', choices: { use_user_pin_as_master: false, barrier_password: 'typed' },
      probe: noHardware, message: 'Please confirm your encryption password',
    },
  ])('Apply Setup refuses an unconfirmed $name', async ({ choices, probe, message }) => {
    const { wizard, view } = await openStep('personal', 6, choices, probe);
    await fireEvent.click(view.getByRole('button', { name: 'Apply Setup' }));
    expect(await view.findByText(message)).toBeInTheDocument();
    expect(wizard.ApplySetup).not.toHaveBeenCalled();
    expect(view.getByRole('button', { name: 'Apply Setup' })).toBeEnabled();
  });

  const unused: {
    name: string; mode: DeploymentMode; step: number; choices: Partial<SetupChoices>; probe?: Partial<EnvironmentProbe>;
  }[] = [
    {
      name: 'encryption password with a hardware strategy', mode: 'personal', step: 5,
      choices: { use_user_pin_as_master: false, barrier_password: 'typed' },
    },
    {
      name: 'enterprise encryption password with a hardware strategy', mode: 'enterprise', step: 4,
      choices: { sealer_backend: 'tpm2', barrier_password: 'typed' },
    },
    {
      name: 'enterprise encryption password on the TPM step with a hardware strategy', mode: 'enterprise', step: 5,
      choices: { sealer_backend: 'tpm2', barrier_password: 'typed' },
    },
    {
      name: 'encryption password with "use User PIN"', mode: 'personal', step: 5,
      choices: { use_user_pin_as_master: true, barrier_password: 'typed' }, probe: noHardware,
    },
    {
      name: 'master password with "use User PIN"', mode: 'personal', step: 4,
      choices: { ...ownMaster, use_user_pin_as_master: true, master_password: 'typed' },
    },
    {
      name: 'master password that is switched off', mode: 'personal', step: 4,
      choices: { ...ownMaster, enable_master_password: false, master_password: 'typed' },
    },
    {
      name: 'master password without the software password store', mode: 'personal', step: 4,
      choices: { ...ownMaster, password_store_mode: 'none', master_password: 'typed' },
    },
    {
      name: 'LUKS passphrase without a LUKS volume', mode: 'personal', step: 5,
      choices: { storage_type: 'barrier', enable_storage: false, storage_passphrase: 'typed' },
    },
    {
      name: 'enterprise LUKS passphrase without a LUKS volume', mode: 'enterprise', step: 4,
      choices: { storage_type: 'barrier', enable_storage: false, storage_passphrase: 'typed' },
    },
  ];

  it.each(unused)('Next ignores the $name', async ({ mode, step, choices, probe }) => {
    const { next } = await openStep(mode, step, choices, probe);
    await next();
    expect(get(wizardStep)).toBe(step + 1);
  });

  it('Apply Setup ignores passwords that the options do not use', async () => {
    const { wizard, view } = await openStep('personal', 6, {
      storage_passphrase: 'typed', master_password: 'typed', barrier_password: 'typed',
    });
    await fireEvent.click(view.getByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
  });

  it('Apply Setup ignores the fields that Quick Setup does not show', async () => {
    const { wizard, view } = await openStep('personal', 6, { ...luks, storage_passphrase: 'typed' });
    setQuickSetup(true);
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
  });

  /** Type into the storage step, go back to Welcome and choose Quick Setup. */
  async function quickSetupAfterManual() {
    const opened = await openStep('personal', 5, {
      ...pins, ...luks, use_user_pin_as_master: false, enable_master_password: true, master_password: 'old-master',
    }, noHardware);
    const { wizard, view, type } = opened;
    await type('wizard-storage-passphrase', 'old-passphrase');
    await type('wizard-storage-confirm', 'other-passphrase');
    await type('wizard-barrier-password', 'old-barrier');
    await type('wizard-barrier-confirm', 'other-barrier');
    for (const step of [4, 3, 2, 1]) {
      await fireEvent.click(view.getByRole('button', { name: 'Back' }));
      await waitFor(() => expect(get(wizardStep)).toBe(step));
    }
    await fireEvent.click(await view.findByRole('button', { name: 'Quick Setup' }));
    await waitFor(() => expect(get(wizardStep)).toBe(4));
    expect(wizard.GenerateSetupPINs).toHaveBeenCalledTimes(1);
    return opened;
  }

  it('Quick Setup sends no storage choice and no password of the manual setup', async () => {
    const { wizard, view } = await quickSetupAfterManual();
    await fireEvent.click(await view.findByTestId('wizard-so-pin-recorded'));
    navigateStep(6);
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
    expect(wizard.ApplySetup.mock.calls[0][0]).toMatchObject({
      quick_setup: true, so_pin: '11223344', user_pin: '55667788',
      storage_type: 'barrier', enable_storage: false, storage_passphrase: '',
      barrier_password: '', enable_master_password: false, master_password: '',
    });
  });

  it.each<{ name: string; manual: Partial<SetupChoices>; probe: Partial<EnvironmentProbe>; sent: Partial<SetupChoices> }>([
    {
      name: 'resets the server and the hierarchy authorization when its summary leaves them out',
      manual: { mode: 'standalone', password_store_mode: 'none', tpm_seal_passwords: false },
      probe: { ...noHardware, server_address: 'probed.example.test:9443' },
      sent: {
        mode: 'standalone', server_address: 'probed.example.test:9443', server_protocol: 'grpc',
        set_hierarchy_auth: false, password_store_mode: 'none', tpm_seal_passwords: false,
      },
    },
    {
      name: 'keeps the server and the hierarchy authorization that its summary shows',
      manual: { mode: 'both', password_store_mode: 'aes_software', tpm_seal_passwords: false },
      probe: {},
      sent: {
        mode: 'both', server_address: 'typed.example.test:9443', server_protocol: 'rest',
        set_hierarchy_auth: true, password_store_mode: 'aes_software', tpm_seal_passwords: false,
      },
    },
  ])('Quick Setup $name', async ({ manual, probe, sent }) => {
    const { wizard, view } = await openStep('personal', 5, {
      ...pins, ...manual, server_address: 'typed.example.test:9443', server_protocol: 'rest',
      set_hierarchy_auth: true, enable_auto_unseal: true, use_user_pin_as_master: false, save_pins_to_store: true,
    }, probe);
    for (const step of [4, 3, 2, 1]) {
      await fireEvent.click(view.getByRole('button', { name: 'Back' }));
      await waitFor(() => expect(get(wizardStep)).toBe(step));
    }
    await fireEvent.click(await view.findByRole('button', { name: 'Quick Setup' }));
    await waitFor(() => expect(get(wizardStep)).toBe(4));
    await fireEvent.click(await view.findByTestId('wizard-so-pin-recorded'));
    navigateStep(6);
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
    expect(wizard.ApplySetup.mock.calls[0][0]).toMatchObject({
      quick_setup: true, enable_auto_unseal: false, use_user_pin_as_master: true, save_pins_to_store: false, ...sent,
    });
  });

  it('Quick Setup empties the confirmation fields of the manual setup', async () => {
    const { view } = await quickSetupAfterManual();
    setQuickSetup(false);
    // Quick Setup reset these too: without them the step shows neither field.
    wizardState.update((s) => ({ ...s, choices: { ...s.choices, ...luks, use_user_pin_as_master: false } }));
    navigateStep(5);
    for (const id of ['wizard-storage-confirm', 'wizard-barrier-confirm']) {
      await waitFor(() => expect(view.container.querySelector(`#${id}`), id).toHaveValue(''));
    }
  });

  it('the manual setup does not send what no step and no summary line shows', async () => {
    const { wizard, view } = await openStep('personal', 6, {
      ...pins, mode: 'standalone', server_address: 'typed.example.test:9443', server_protocol: 'rest',
      set_hierarchy_auth: true, so_pin_recorded: true,
      storage_type: 'barrier', enable_storage: false, storage_size_gb: 7, storage_passphrase: 'typed',
      password_store_mode: 'aes_software', use_user_pin_as_master: true,
      enable_master_password: true, master_password: 'typed', barrier_password: 'typed',
    }, noHardware);
    await fireEvent.click(view.getByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
    expect(wizard.ApplySetup.mock.calls[0][0]).toMatchObject({
      ...pins, quick_setup: false, server_address: '', server_protocol: 'grpc',
      set_hierarchy_auth: false, so_pin_recorded: false, storage_size_gb: 2, storage_passphrase: '',
      enable_master_password: false, master_password: '', barrier_password: '',
    });
  });

  it('the manual setup does not send an encryption password when the TPM protects the barrier', async () => {
    const { wizard, view } = await openStep('personal', 6, {
      ...pins, sealer_backend: 'passphrase', use_user_pin_as_master: false,
      barrier_password: 'typed', set_hierarchy_auth: true,
    });
    await fireEvent.click(view.getByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
    expect(wizard.ApplySetup.mock.calls[0][0]).toMatchObject({
      sealer_backend: 'passphrase', barrier_password: '', set_hierarchy_auth: true,
    });
  });

  it('the manual setup sends what its steps show', async () => {
    const shown: Partial<SetupChoices> = {
      ...ownMaster, ...luks, storage_size_gb: 7, mode: 'both',
      server_address: 'typed.example.test:9443', server_protocol: 'rest', enable_auto_unseal: true,
    };
    const { wizard, view, type, next } = await openStep('personal', 4, shown, noHardware);
    await type('wizard-master-password', 'own-master');
    await type('wizard-master-confirm', 'own-master');
    await next();
    await waitFor(() => expect(view.container.querySelector('#wizard-storage-passphrase')).not.toBeNull());
    await type('wizard-storage-passphrase', 'own-passphrase');
    await type('wizard-storage-confirm', 'own-passphrase');
    await type('wizard-barrier-password', 'own-barrier');
    await type('wizard-barrier-confirm', 'own-barrier');
    await next();
    await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
    await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
    expect(wizard.ApplySetup.mock.calls[0][0]).toMatchObject({
      ...shown, master_password: 'own-master', storage_passphrase: 'own-passphrase', barrier_password: 'own-barrier',
    });
  });

  it('checks the enterprise fields after Quick Setup too', async () => {
    const { view, next } = await openStep('enterprise', 4, { ...luks, storage_passphrase: 'typed' });
    setQuickSetup(true);
    await next();
    expect(get(wizardStep)).toBe(4);
    expect(view.getByText('Please confirm your LUKS passphrase')).toBeInTheDocument();
  });
});

describe('SetupWizard personal setup after the enterprise steps', () => {
  /** What only the enterprise steps can set. */
  const enterpriseOnly = [
    'organization_name', 'min_pin_length', 'pin_max_attempts', 'require_encrypted_storage', 'require_tpm',
    'allow_auto_unseal', 'allow_theme', 'allow_trust_store', 'allow_audit_log', 'allow_sealed_data',
    'allow_change_pin', 'allow_extension', 'force_extension_auth', 'force_extension_pairing',
    'force_extension_audit', 'allow_configure_extension', 'fido2_require_user_presence', 'fido2_user_intent_check',
  ] as const;

  async function open() {
    const wizard = installMock();
    const view = render(SetupWizard);
    await waitFor(() => expect(get(wizardState).probe).toBeTruthy());
    const press = async (name: string, step: number) => {
      await fireEvent.click(await view.findByRole('button', { name }));
      await waitFor(() => expect(get(wizardStep)).toBe(step));
    };
    /** Click a card of the Deployment step. */
    const deploy = async (mode: DeploymentMode, step: number) => {
      await waitFor(() => expect(view.container.querySelectorAll('button.mode-card')).toHaveLength(2));
      const cards = view.container.querySelectorAll('button.mode-card');
      await fireEvent.click(cards[mode === 'personal' ? 0 : 1]);
      await waitFor(() => expect(get(wizardStep)).toBe(step));
    };
    /** Apply from the summary and return what was sent. */
    const apply = async (): Promise<SetupChoices> => {
      await fireEvent.click(await view.findByRole('button', { name: 'Apply Setup' }));
      await waitFor(() => expect(wizard.ApplySetup).toHaveBeenCalledTimes(1));
      return wizard.ApplySetup.mock.calls[0][0];
    };
    return { view, press, deploy, apply };
  }
  type Opened = Awaited<ReturnType<typeof open>>;

  /** Change every field of the enterprise policy step except the SO PIN,
   *  which the personal steps show too. */
  async function changePolicy({ view }: Opened) {
    const before = get(wizardChoices);
    await waitFor(() => expect(view.container.querySelector('#wizard-org-name')).not.toBeNull());
    for (const [id, value] of [
      ['wizard-org-name', 'Example Org'], ['wizard-enterprise-min-pin', '12'], ['wizard-enterprise-pin-max-attempts', '9'],
    ]) {
      await fireEvent.input(view.container.querySelector(`#${id}`) as HTMLInputElement, { target: { value } });
    }
    for (const box of view.getAllByRole('checkbox')) await fireEvent.click(box);
    const after = get(wizardChoices);
    expect(after.require_tpm).toBe(true);
    // Each listed choice changed, and the step sets nothing that is not listed.
    const changed = (Object.keys(after) as (keyof SetupChoices)[]).filter((key) => after[key] !== before[key]);
    expect(changed.sort()).toEqual([...enterpriseOnly].sort());
  }

  async function finishQuickSetup({ view, press, apply }: Opened) {
    await fireEvent.click(await view.findByTestId('wizard-so-pin-recorded'));
    await press('Continue to Summary', 6);
    return apply();
  }

  /** What Quick Setup, Personal sends when nobody opened the enterprise steps. */
  async function freshQuickSetup() {
    const opened = await open();
    await opened.press('Quick Setup', 2);
    await opened.deploy('personal', 4);
    const sent = await finishQuickSetup(opened);
    cleanup();
    resetWizard();
    return sent;
  }

  it('Quick Setup sends no enterprise choice made before it', async () => {
    const fresh = await freshQuickSetup();
    const opened = await open();
    await opened.press('Next', 2);
    await opened.deploy('enterprise', 3);
    await changePolicy(opened);
    await opened.press('Back', 2);
    await opened.press('Back', 1);
    await opened.press('Quick Setup', 2);
    await opened.deploy('personal', 4);
    const sent = await finishQuickSetup(opened);
    expect(sent.require_tpm).toBe(false);
    expect(sent).toEqual(fresh);
  });

  it('Quick Setup sends no enterprise choice made after it', async () => {
    const fresh = await freshQuickSetup();
    const opened = await open();
    await opened.press('Quick Setup', 2);
    await opened.deploy('enterprise', 3);
    await changePolicy(opened);
    // The enterprise storage step, which Quick Setup does not show either.
    setChoice('storage_type', 'luks');
    setChoice('enable_storage', true);
    setChoice('storage_size_gb', 7);
    setChoice('storage_passphrase', 'enterprise-passphrase');
    setChoice('barrier_password', 'enterprise-barrier');
    setChoice('enable_auto_unseal', true);
    await opened.press('Back', 2);
    await opened.deploy('personal', 4);
    const sent = await finishQuickSetup(opened);
    expect(sent.require_tpm).toBe(false);
    expect(sent).toEqual(fresh);
  });

  it('Quick Setup keeps what its summary edits when Personal is chosen again', async () => {
    const opened = await open();
    await opened.press('Quick Setup', 2);
    await opened.deploy('personal', 4);
    setChoice('enable_auto_unseal', true);
    await opened.press('Back', 2);
    await opened.deploy('personal', 4);
    expect(await finishQuickSetup(opened)).toMatchObject({ enable_auto_unseal: true });
  });

  it('the manual setup sends no enterprise choice', async () => {
    const opened = await open();
    await opened.press('Next', 2);
    await opened.deploy('enterprise', 3);
    const before = get(wizardChoices);
    await changePolicy(opened);
    await opened.press('Back', 2);
    await opened.deploy('personal', 3);
    navigateStep(6);
    const sent = await opened.apply();
    expect(sent.require_tpm).toBe(false);
    for (const key of enterpriseOnly) {
      if (key !== 'require_tpm') expect(sent[key], key).toBe(before[key]);
    }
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

  it.each([
    ['rejected', 'no connection'],
    ['null', 'no answer'],
    ['sealer', 'TPM 2.0: no connection'],
  ])('chooses nothing in Quick Setup from a failed check (%s)', async (kind, text) => {
    const wizard = installMock();
    const good = await wizard.ProbeEnvironment();
    const before = get(wizardChoices).sealer_backend;
    if (kind === 'rejected') {
      wizard.ProbeEnvironment.mockRejectedValueOnce(new Error('no connection'));
    } else if (kind === 'null') {
      wizard.ProbeEnvironment.mockResolvedValueOnce(null);
    } else {
      wizard.ProbeEnvironment.mockResolvedValueOnce({
        ...good,
        available_sealers: [{ ...good.available_sealers[0], available: false, error: 'no connection' }],
      });
    }
    const view = render(SetupWizard);
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent(text));

    await fireEvent.click(view.getByRole('button', { name: 'Quick Setup' }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(get(wizardChoices).sealer_backend).toBe(before);
    expect(wizard.GenerateSetupPINs).not.toHaveBeenCalled();
    expect(view.getByRole('button', { name: 'Quick Setup' })).toBeInTheDocument();

    await fireEvent.click(view.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(view.queryByRole('alert')).toBeNull());
    await fireEvent.click(view.getByRole('button', { name: 'Quick Setup' }));
    await waitFor(() => expect(get(wizardChoices).sealer_backend).toBe('tpm2'));
  });

  it('waits in Quick Setup for a check that is still running', async () => {
    const wizard = installMock();
    const good = await wizard.ProbeEnvironment();
    let answer: (env: unknown) => void = () => {};
    wizard.ProbeEnvironment.mockReturnValueOnce(new Promise((resolve) => { answer = resolve; }));
    const view = render(SetupWizard);
    await fireEvent.click(view.getByRole('button', { name: 'Quick Setup' }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(wizard.GenerateSetupPINs).not.toHaveBeenCalled();
    answer(good);
    await waitFor(() => expect(get(wizardChoices).sealer_backend).toBe('tpm2'));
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
