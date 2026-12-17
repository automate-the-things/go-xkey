import { describe, it, expect, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import { resetWizard, setChoice, wizardChoices } from './wizard';

// SPEC row phone-tcp-opt-in: the SO provisioning form carries both phone
// transport policy choices to SetupWizardService.ApplySOProvisioning, so a
// wizard submission can seal a locked TCP denial.
describe('wizard store: phone transport policy', () => {
  beforeEach(() => {
    resetWizard();
  });

  it('submits both transport choices, off by default', () => {
    const choices = get(wizardChoices);
    expect(choices.phone_allow_tcp_transport).toBe(false);
    expect(choices.lock_phone_transport_policy).toBe(false);
    const payload = JSON.parse(JSON.stringify(choices));
    expect(payload).toHaveProperty('phone_allow_tcp_transport', false);
    expect(payload).toHaveProperty('lock_phone_transport_policy', false);
  });

  it('submits a locked denial the SO chose', () => {
    setChoice('lock_phone_transport_policy', true);
    setChoice('phone_allow_tcp_transport', false);
    const payload = JSON.parse(JSON.stringify(get(wizardChoices)));
    expect(payload.lock_phone_transport_policy).toBe(true);
    expect(payload.phone_allow_tcp_transport).toBe(false);
  });

  it('submits an allowing policy the SO chose', () => {
    setChoice('phone_allow_tcp_transport', true);
    expect(get(wizardChoices).phone_allow_tcp_transport).toBe(true);
  });
});
