import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import App from './App.svelte';
import { setSetupComplete, setupComplete } from '$lib/stores/app';
import { resetWizard, setResult, wizardOnboardingChoices, wizardState } from '$lib/stores/wizard';
import { setAuthMode, setEnterpriseMode } from '$lib/stores/auth';
import { clearTouchPending } from '$lib/stores/touch';

/**
 * The backend sends setup:completed and setup:user_onboarded as soon as it is
 * done. The wizard must stay until the user has seen the results and closes it.
 */

type Handler = (data: unknown) => void;
let handlers: Record<string, Handler[]> = {};

function emit(event: string): void {
  (handlers[event] ?? []).forEach((h) => h({ type: event, payload: {} }));
}

/** A backend on which every call that is not in services answers null. */
function installApp(services: Record<string, Record<string, unknown>>): void {
  handlers = {};
  (window as any).runtime = {
    EventsOn: (event: string, cb: Handler) => {
      (handlers[event] ??= []).push(cb);
    },
  };
  (window as any).go = {
    services: new Proxy({}, {
      get: (_t, service: string) => new Proxy({}, {
        get: (_m, method: string) => services[service]?.[method] ?? (async () => null),
      }),
    }),
  };
}

const done = { success: true, errors: [], warnings: ['check the audit log'], setup_complete: true };

beforeEach(() => {
  vi.stubGlobal('matchMedia', vi.fn(() => ({
    matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn(),
  })));
});

afterEach(() => {
  cleanup();
  resetWizard();
  setSetupComplete(true);
  setEnterpriseMode(false);
  setAuthMode('locked');
  delete (window as any).go;
  delete (window as any).runtime;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

// The first render of the whole app and the first role queries over all its
// styles take many seconds on a loaded CI runner. The imports are static, so
// that time counts in the first test, not in the loading of the file.
const TEST_TIMEOUT = 60_000;
/** For each findBy and waitFor, which give up after 1000 ms by default. */
const SLOW = { timeout: 20_000 };

describe('App with the setup wizard', { timeout: TEST_TIMEOUT }, () => {
  it('keeps the results of onboarding until the user closes the wizard', async () => {
    const state = {
      setup_complete: false, enterprise_mode: true, enterprise_wizard_mode: 'user_onboarding',
      so_pin_set: true, user_pin_set: false,
    };
    const clearClipboard = vi.fn().mockResolvedValue(undefined);
    installApp({
      ClipboardService: { ClearClipboard: clearClipboard },
      SetupWizardService: {
        GetStartupState: vi.fn(async () => ({ ...state })),
        ApplyUserOnboarding: vi.fn(async () => {
          state.setup_complete = true;
          // The event arrives before the call returns.
          emit('setup:user_onboarded');
          return done;
        }),
      },
    });
    const view = render(App);

    await fireEvent.click(await view.findByRole('button', { name: 'Begin Onboarding' }, SLOW));
    await fireEvent.input(await view.findByLabelText('Security Officer PIN', undefined, SLOW), { target: { value: '11223344' } });
    await fireEvent.input(view.getByLabelText('New User PIN'), { target: { value: '55667788' } });
    await fireEvent.input(view.getByLabelText('Confirm User PIN'), { target: { value: '55667788' } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Complete Onboarding' }, SLOW));

    expect(await view.findByText('check the audit log', undefined, SLOW)).toBeInTheDocument();
    expect(get(setupComplete)).toBe(true);
    expect(clearClipboard).not.toHaveBeenCalled();

    await fireEvent.click(view.getByRole('button', { name: 'Get Started' }));
    await waitFor(() => expect(view.container.querySelector('.wizard-overlay')).toBeNull(), SLOW);
    expect(clearClipboard).toHaveBeenCalled();
    expect(get(wizardOnboardingChoices).so_pin).toBe('');
    expect(get(wizardState).result).toBeNull();
  });

  it('keeps the results of a personal setup when setup:completed arrives', async () => {
    installApp({
      SetupWizardService: {
        GetStartupState: vi.fn(async () => ({
          setup_complete: false, enterprise_mode: false, enterprise_wizard_mode: 'so_provisioning',
          so_pin_set: false, user_pin_set: false,
        })),
      },
    });
    const view = render(App);
    expect(await view.findByRole('heading', { name: 'Welcome to xKey' }, SLOW)).toBeInTheDocument();

    emit('setup:completed');
    setResult(done);
    expect(await view.findByText('check the audit log', undefined, SLOW)).toBeInTheDocument();
    expect(get(setupComplete)).toBe(true);
    expect(view.getByRole('button', { name: 'Get Started' })).toBeInTheDocument();
  });
});

describe('App touch prompt', { timeout: TEST_TIMEOUT }, () => {
  const send = (event: string, data: unknown) => (handlers[event] ?? []).forEach((h) => h(data));
  const shown = { operation: 'register', rp_id: 'example.com', rp_name: 'Example', user_name: 'alice' };

  afterEach(() => clearTouchPending());

  it('answers with the name of the request that it shows', async () => {
    setSetupComplete(true);
    const approve = vi.fn().mockResolvedValue(true);
    installApp({ FIDO2DeviceService: { ApproveTouchRequestByName: approve } });
    const view = render(App);
    const button = await view.findByTestId('touch-button', undefined, SLOW);
    await waitFor(() => expect(handlers['fido2:touch_request']).toBeDefined(), SLOW);

    // A request that was settled before its prompt has no name to answer with.
    send('fido2:touch_request', { ...shown, request: '' });
    send('fido2:touch_required', shown);
    await tick();
    expect(button).toBeDisabled();

    send('fido2:touch_request', { ...shown, request: 'request-a' });
    send('fido2:touch_required', shown);
    await waitFor(() => expect(button).toBeEnabled(), SLOW);
    await fireEvent.click(button);
    expect(approve.mock.calls).toEqual([['request-a']]);

    send('fido2:touch_resolved', { request: 'request-a', approved: true });
    await waitFor(() => expect(button).toBeDisabled(), SLOW);
  });
});
