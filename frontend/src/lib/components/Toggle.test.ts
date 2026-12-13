import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup, fireEvent } from '@testing-library/svelte';
import Toggle from './Toggle.svelte';
import OIDCProviderDialog from './OIDCProviderDialog.svelte';
import UnsealDialog from './UnsealDialog.svelte';
import type { OIDCProviderEntry } from '$lib/api/backend';

/**
 * Every switch has an accessible name: a screen reader announces what it
 * turns on, not only the role and state.
 */

afterEach(() => {
  cleanup();
});

describe('Toggle', () => {
  it('names the switch by its visible label', () => {
    const view = render(Toggle, { props: { label: 'Require auth for read' } });
    expect(view.getByRole('switch', { name: 'Require auth for read' })).toBeInTheDocument();
  });

  it('names the switch by an aria-label passed by the caller', () => {
    const view = render(Toggle, { props: { 'aria-label': 'Auto-unseal policy-a' } });
    expect(view.getByRole('switch', { name: 'Auto-unseal policy-a' })).toBeInTheDocument();
  });
});

describe('OIDCProviderDialog switches', () => {
  const aws: OIDCProviderEntry = {
    name: 'aws-sso',
    type: 'aws',
    issuer: '',
    client_id: '',
    redirect_url: '',
    scopes: [],
    auto_refresh: 0,
    background: false,
  } as unknown as OIDCProviderEntry;

  it('names Cross-device flow, DPoP token binding and Background mode', async () => {
    const view = render(OIDCProviderDialog, { props: { open: true, mode: 'edit', provider: aws } });

    expect(view.getByRole('switch', { name: 'Cross-device flow' })).toBeInTheDocument();

    await fireEvent.click(view.getByRole('button', { name: /Advanced Settings/ }));

    expect(view.getByRole('switch', { name: 'DPoP token binding (RFC 9449)' })).toBeInTheDocument();
    expect(view.getByRole('switch', { name: 'Background mode' })).toBeInTheDocument();
  });
});

describe('UnsealDialog switch', () => {
  it('names Auto-unseal with TPM', () => {
    const view = render(UnsealDialog, { props: { open: true, strategy: 'tpm2' } });
    expect(view.getByRole('switch', { name: 'Auto-unseal with TPM' })).toBeInTheDocument();
  });
});
