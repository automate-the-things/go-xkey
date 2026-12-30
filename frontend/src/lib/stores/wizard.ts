import { writable, derived } from 'svelte/store';
import type { DeploymentMode, EnvironmentProbe, SetupChoices, SetupResult, UserOnboardingChoices } from '$lib/types/setup';

export interface SetupProgressStep {
  step: number;
  total_steps: number;
  label: string;
}

/** Which wizard flow is active. */
export type WizardFlow = 'setup' | 'user_onboarding';

export interface WizardState {
  flow: WizardFlow;
  step: number;
  isQuickSetup: boolean;
  probe: EnvironmentProbe | null;
  choices: SetupChoices;
  onboardingChoices: UserOnboardingChoices;
  applying: boolean;
  result: SetupResult | null;
  error: string | null;
  progress: SetupProgressStep | null;
}

const defaultChoices: SetupChoices = {
  mode: 'standalone',
  deployment_mode: '',
  server_address: '',
  server_protocol: 'grpc',
  enable_storage: false,
  storage_size_gb: 2,
  storage_passphrase: '',
  enable_master_password: false,
  master_password: '',
  tpm_seal_passwords: true,
  password_store_mode: 'aes_software',
  so_pin: '',
  user_pin: '',
  use_user_pin_as_master: true,
  save_pins_to_store: false,
  so_pin_recorded: false,
  set_hierarchy_auth: false,
  enable_auto_unseal: false,
  storage_type: 'barrier',
  barrier_password: '',
  sealer_backend: '',
  allow_extension: true,
  force_extension_auth: true,
  force_extension_pairing: true,
  force_extension_audit: true,
  allow_configure_extension: true,
  fido2_require_user_presence: true,
  fido2_user_intent_check: true,
  require_tpm: false,
};

/** The choices that only the enterprise steps show, at their defaults. One
 *  without a default is undefined, so it is not sent. */
const enterpriseOnlyDefaults: Partial<SetupChoices> = {
  organization_name: undefined,
  min_pin_length: undefined,
  pin_max_attempts: undefined,
  require_encrypted_storage: undefined,
  require_tpm: defaultChoices.require_tpm,
  allow_auto_unseal: undefined,
  allow_theme: undefined,
  allow_trust_store: undefined,
  allow_audit_log: undefined,
  allow_sealed_data: undefined,
  allow_change_pin: undefined,
  allow_extension: defaultChoices.allow_extension,
  force_extension_auth: defaultChoices.force_extension_auth,
  force_extension_pairing: defaultChoices.force_extension_pairing,
  force_extension_audit: defaultChoices.force_extension_audit,
  allow_configure_extension: defaultChoices.allow_configure_extension,
  fido2_require_user_presence: defaultChoices.fido2_require_user_presence,
  fido2_user_intent_check: defaultChoices.fido2_user_intent_check,
};

const defaultOnboardingChoices: UserOnboardingChoices = {
  so_pin: '',
  user_pin: '',
  barrier_password: '',
};

const initialState: WizardState = {
  flow: 'setup',
  step: 1,
  isQuickSetup: false,
  probe: null,
  choices: { ...defaultChoices },
  onboardingChoices: { ...defaultOnboardingChoices },
  applying: false,
  result: null,
  error: null,
  progress: null,
};

export const wizardState = writable<WizardState>(initialState);

export const wizardStep = derived(wizardState, ($s) => $s.step);
export const wizardFlow = derived(wizardState, ($s) => $s.flow);
export const wizardProbe = derived(wizardState, ($s) => $s.probe);
export const wizardChoices = derived(wizardState, ($s) => $s.choices);
export const wizardOnboardingChoices = derived(wizardState, ($s) => $s.onboardingChoices);
export const wizardApplying = derived(wizardState, ($s) => $s.applying);
export const wizardResult = derived(wizardState, ($s) => $s.result);
export const wizardProgress = derived(wizardState, ($s) => $s.progress);
export const wizardDeploymentMode = derived(wizardState, ($s) => $s.choices.deployment_mode);
export const wizardIsQuickSetup = derived(wizardState, ($s) => $s.isQuickSetup);

/** Maximum step for the current flow and deployment mode. */
export const wizardMaxStep = derived(wizardState, ($s) => {
  if ($s.flow === 'user_onboarding') return 3;
  // Setup flow: both personal and enterprise have 6 steps.
  // Before deployment mode is chosen, cap at 2 (Welcome + Deployment).
  if ($s.choices.deployment_mode === '') return 2;
  return 6;
});

export function setWizardFlow(flow: WizardFlow): void {
  wizardState.update((s) => ({ ...s, flow, step: 1 }));
}

export function navigateStep(step: number): void {
  wizardState.update((s) => {
    const max = s.flow === 'user_onboarding' ? 3 : (s.choices.deployment_mode === '' ? 2 : 6);
    if (step < 1) step = 1;
    if (step > max) step = max;
    return { ...s, step, error: null };
  });
}

export function setChoice<K extends keyof SetupChoices>(key: K, value: SetupChoices[K]): void {
  wizardState.update((s) => ({
    ...s,
    choices: { ...s.choices, [key]: value },
  }));
}

/** Reset the server without a server mode, and the hierarchy authorization
 *  without a TPM: no personal step and no summary line shows them then. */
function resetUnshownHost(choices: SetupChoices, probe: EnvironmentProbe | null): void {
  if (choices.mode === 'standalone') {
    choices.server_address = probe?.server_address || defaultChoices.server_address;
    choices.server_protocol = defaultChoices.server_protocol;
  }
  if (!probe?.tpm_available && !probe?.tpm_device_exists) {
    choices.set_hierarchy_auth = defaultChoices.set_hierarchy_auth;
  }
}

/** Drop the choices of the manual setup that Quick Setup does not show: the
 *  storage choice, the passwords, auto-unseal, "use User PIN", saving the PIN,
 *  and what its summary leaves out. What the summary shows stays. The choice
 *  of Personal drops the enterprise policy (setDeploymentMode). */
export function resetHiddenChoices(): void {
  const { enable_storage, storage_type, storage_size_gb, storage_passphrase,
    enable_master_password, master_password, barrier_password,
    enable_auto_unseal, use_user_pin_as_master, save_pins_to_store } = defaultChoices;
  wizardState.update((s) => {
    const choices: SetupChoices = {
      ...s.choices, enable_storage, storage_type, storage_size_gb, storage_passphrase,
      enable_master_password, master_password, barrier_password,
      enable_auto_unseal, use_user_pin_as_master, save_pins_to_store,
    };
    resetUnshownHost(choices, s.probe);
    return { ...s, choices };
  });
}

/** The choices that a personal setup sends: one that no personal step and no
 *  summary line shows goes out at its default. The wizard keeps what the user
 *  typed, so the field still holds it when an option shows it again. */
export function personalSetupChoices(s: WizardState): SetupChoices {
  const choices: SetupChoices = { ...s.choices, ...enterpriseOnlyDefaults };
  resetUnshownHost(choices, s.probe);
  if (!s.isQuickSetup) choices.so_pin_recorded = defaultChoices.so_pin_recorded;

  if (choices.storage_type !== 'luks' || !choices.enable_storage) {
    choices.storage_passphrase = defaultChoices.storage_passphrase;
  }
  // The summary shows the size of every LUKS volume.
  if (choices.storage_type !== 'luks') choices.storage_size_gb = defaultChoices.storage_size_gb;

  if (choices.password_store_mode === 'tpm_sealed' || choices.use_user_pin_as_master) {
    choices.enable_master_password = defaultChoices.enable_master_password;
  }
  if (choices.password_store_mode !== 'aes_software' || !choices.enable_master_password) {
    choices.master_password = defaultChoices.master_password;
  }

  const hardwareBarrier = !!s.probe?.barrier_strategies?.some((b) => b.available && b.hardware_backed);
  if (hardwareBarrier || choices.use_user_pin_as_master) {
    choices.barrier_password = defaultChoices.barrier_password;
  }
  return choices;
}

export function setOnboardingChoice<K extends keyof UserOnboardingChoices>(key: K, value: UserOnboardingChoices[K]): void {
  wizardState.update((s) => ({
    ...s,
    onboardingChoices: { ...s.onboardingChoices, [key]: value },
  }));
}

export function setQuickSetup(isQuick: boolean): void {
  wizardState.update((s) => ({ ...s, isQuickSetup: isQuick }));
}

/** Choose the deployment. Personal drops the choices that only the enterprise
 *  steps show: no personal step could show or change them. */
export function setDeploymentMode(mode: DeploymentMode): void {
  wizardState.update((s) => ({
    ...s,
    choices: {
      ...s.choices, ...(mode === 'personal' ? enterpriseOnlyDefaults : {}), deployment_mode: mode,
    },
  }));
}

export function setProbe(probe: EnvironmentProbe): void {
  wizardState.update((s) => ({ ...s, probe }));
}

export function setApplying(applying: boolean): void {
  wizardState.update((s) => ({ ...s, applying, progress: null }));
}

export function setResult(result: SetupResult): void {
  wizardState.update((s) => ({ ...s, result, applying: false, progress: null }));
}

export function setError(error: string): void {
  wizardState.update((s) => ({ ...s, error, applying: false, progress: null }));
}

export function setProgress(progress: SetupProgressStep): void {
  wizardState.update((s) => ({ ...s, progress }));
}

export function resetWizard(): void {
  wizardState.set(initialState);
}
