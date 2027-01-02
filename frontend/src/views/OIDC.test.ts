import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import OIDC from './OIDC.svelte';
import { oidcState } from '$lib/stores/oidc';
import { notifications, clearAllNotifications } from '$lib/stores/notifications';
import type { OIDCProviderEntry, OIDCTokenInfo } from '$lib/api/backend';

/**
 * The OIDC view lists the providers and tokens of the bound OIDCService. A
 * failed load shows its message in place of the list, never the empty state.
 */

const provider: OIDCProviderEntry = {
  name: 'example-idp',
  type: 'oidc',
  issuer: 'https://idp.test',
  client_id: 'client-1',
  redirect_url: 'http://localhost:8085/callback',
  scopes: ['openid'],
  auto_refresh: 0,
  background: false,
};

const token: OIDCTokenInfo = {
  provider: 'example-idp',
  issuer: 'https://idp.test',
  subject: 'subject-1',
  email: '',
  name: '',
  expires_at: '2030-01-01T00:00:00Z',
  expires_in: 3600,
  scopes: [],
  is_expired: false,
  has_refresh: false,
  has_dpop: false,
};

function installMock() {
  const oidc = {
    GetTemplates: vi.fn().mockResolvedValue([
      { name: 'custom', description: 'Custom OIDC provider', issuer: '', scopes: null, requires_region: false, requires_issuer: true, type: 'oidc' },
    ]),
    ListProviders: vi.fn().mockResolvedValue([]),
    // A nil slice of Go is null here.
    ListTokens: vi.fn().mockResolvedValue(null),
    GetAllRefreshStatus: vi.fn().mockResolvedValue([]),
    AddProvider: vi.fn().mockResolvedValue(null),
    Login: vi.fn().mockResolvedValue({ success: true, token }),
  };
  (window as any).go = { services: { OIDCService: oidc } };
  return oidc;
}

/** Resolves when the view has made its last call of the initial load. */
async function loaded(oidc: ReturnType<typeof installMock>) {
  await waitFor(() => expect(oidc.GetAllRefreshStatus).toHaveBeenCalled());
}

/** Resolves when the calls that need no timer are over. */
async function settled() {
  await new Promise((resolve) => setTimeout(resolve, 0));
}

/** Fills the dialog for a custom provider and presses its save button. */
async function addThroughDialog(view: { baseElement: HTMLElement }) {
  const page = within(view.baseElement);
  // The empty state has an Add Provider button too; the toolbar's is first.
  await fireEvent.click(page.getAllByRole('button', { name: 'Add Provider' })[0]);
  const dialog = await page.findByRole('dialog');
  await fireEvent.click(within(dialog).getByRole('button', { name: /^Custom/ }));
  await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: ' new-idp ' } });
  await fireEvent.input(within(dialog).getByLabelText('Issuer URL'), { target: { value: 'https://new.test' } });
  await fireEvent.input(within(dialog).getByLabelText('Client ID'), { target: { value: 'client-2' } });
  await fireEvent.click(within(dialog).getByRole('button', { name: 'Add Provider' }));
}

beforeEach(() => {
  oidcState.set({ providers: [], tokens: {}, refreshStatus: {}, loading: false, searchQuery: '' });
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  cleanup();
  clearAllNotifications();
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('OIDC view', () => {
  it.each(['GetTemplates', 'ListProviders', 'ListTokens'] as const)(
    'makes no further call when it is left during %s',
    async (method) => {
      const oidc = installMock();
      let answer: (value: unknown) => void = () => {};
      oidc[method].mockReturnValue(new Promise((resolve) => { answer = resolve; }));
      const setIntervalSpy = vi.spyOn(globalThis, 'setInterval');
      const view = render(OIDC);
      await waitFor(() => expect(oidc[method]).toHaveBeenCalledTimes(1));
      view.unmount();
      const calls = () => Object.values(oidc).map((fn) => fn.mock.calls.length);
      const before = calls();
      // waitFor sets intervals of its own.
      setIntervalSpy.mockClear();
      answer([]);
      await settled();
      expect(calls()).toEqual(before);
      expect(setIntervalSpy).not.toHaveBeenCalled();
    },
  );

  it('lists the providers of the backend', async () => {
    const oidc = installMock();
    oidc.ListProviders.mockResolvedValue([provider]);
    const view = render(OIDC);
    expect(await view.findByText('example-idp')).toBeInTheDocument();
    expect(view.queryByText('No OIDC Providers')).not.toBeInTheDocument();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows the empty states for empty lists', async () => {
    const oidc = installMock();
    // The mock answers null for the tokens: the one on show goes away.
    oidcState.update((s) => ({ ...s, tokens: { 'example-idp': token } }));
    const view = render(OIDC);
    await loaded(oidc);
    expect(view.getByText('No OIDC Providers')).toBeInTheDocument();
    await fireEvent.click(view.getByRole('tab', { name: 'Tokens' }));
    expect(view.getByText('No Active Tokens')).toBeInTheDocument();
    expect(view.queryByText('subject-1')).not.toBeInTheDocument();
    expect(get(oidcState).tokens).toEqual({});
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows a failed provider load in place of the empty state', async () => {
    const oidc = installMock();
    oidc.ListProviders.mockRejectedValue('providers unreadable');
    const view = render(OIDC);
    await loaded(oidc);
    expect(view.getByRole('alert')).toHaveTextContent('providers unreadable');
    expect(view.queryByText('No OIDC Providers')).not.toBeInTheDocument();
  });

  it('shows a failed provider load in place of an old list', async () => {
    const oidc = installMock();
    oidcState.update((s) => ({ ...s, providers: [provider] }));
    oidc.ListProviders.mockRejectedValue('providers unreadable');
    const view = render(OIDC);
    await loaded(oidc);
    expect(view.getByRole('alert')).toHaveTextContent('providers unreadable');
    expect(view.queryByText('example-idp')).not.toBeInTheDocument();
  });

  it('shows a failed token load in place of the empty state', async () => {
    const oidc = installMock();
    oidc.ListTokens.mockRejectedValue('tokens unreadable');
    const view = render(OIDC);
    await loaded(oidc);
    await fireEvent.click(view.getByRole('tab', { name: 'Tokens' }));
    expect(view.getByRole('alert')).toHaveTextContent('tokens unreadable');
    expect(view.queryByText('No Active Tokens')).not.toBeInTheDocument();
  });

  it('shows a failed provider load in place of an empty token list', async () => {
    const oidc = installMock();
    oidc.ListProviders.mockRejectedValue('providers unreadable');
    oidc.ListTokens.mockResolvedValue([]);
    const view = render(OIDC);
    await loaded(oidc);
    await fireEvent.click(view.getByRole('tab', { name: 'Tokens' }));
    expect(view.getByRole('alert')).toHaveTextContent('providers unreadable');
    expect(view.queryByText('No Active Tokens')).not.toBeInTheDocument();
  });

  it('loads the tokens again after a login that follows a failed token load', async () => {
    const oidc = installMock();
    oidc.ListProviders.mockResolvedValue([provider]);
    oidc.ListTokens.mockRejectedValueOnce('tokens unreadable').mockResolvedValue([token]);
    const view = render(OIDC);
    await loaded(oidc);
    await fireEvent.click(view.getByRole('button', { name: 'Login' }));
    await waitFor(() => expect(oidc.ListTokens).toHaveBeenCalledTimes(2));
    await fireEvent.click(view.getByRole('tab', { name: 'Tokens' }));
    expect(await view.findByText('subject-1')).toBeInTheDocument();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('keeps the session of a login that the reloaded list does not have', async () => {
    const oidc = installMock();
    const other = { ...token, provider: 'other-idp', subject: 'subject-2' };
    oidc.ListProviders.mockResolvedValue([provider]);
    oidc.ListTokens.mockRejectedValueOnce('tokens unreadable').mockResolvedValue([other]);
    const view = render(OIDC);
    await loaded(oidc);
    await fireEvent.click(view.getByRole('button', { name: 'Login' }));
    await fireEvent.click(view.getByRole('tab', { name: 'Tokens' }));
    expect(await view.findByText('subject-2')).toBeInTheDocument();
    expect(view.getByText('subject-1')).toBeInTheDocument();
  });

  it('keeps the lists when there is no binding', async () => {
    oidcState.update((s) => ({ ...s, providers: [provider], tokens: { 'example-idp': token } }));
    const polling = vi.spyOn(globalThis, 'setInterval');
    const view = render(OIDC);
    // The status polling starts when both loads are over.
    await waitFor(() => expect(polling).toHaveBeenCalledWith(expect.any(Function), 10000));
    expect(view.getByText('example-idp')).toBeInTheDocument();
    await fireEvent.click(view.getByRole('tab', { name: 'Tokens' }));
    expect(view.getByText('subject-1')).toBeInTheDocument();
  });

  it('keeps the alert of the providers when the binding is gone', async () => {
    const oidc = installMock();
    oidc.ListProviders.mockRejectedValue('providers unreadable');
    const view = render(OIDC);
    await loaded(oidc);
    delete (window as any).go;
    // The add reloads the providers, since the alert is on show.
    await addThroughDialog(view);
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    await settled();
    expect(view.getByRole('alert')).toHaveTextContent('providers unreadable');
  });

  it('keeps the alert of the tokens when the binding is gone', async () => {
    const oidc = installMock();
    oidc.ListProviders.mockResolvedValue([provider]);
    oidc.ListTokens.mockRejectedValue('tokens unreadable');
    const view = render(OIDC);
    await loaded(oidc);
    delete (window as any).go;
    // The login fails, and a failed login reloads the tokens.
    await fireEvent.click(view.getByRole('button', { name: 'Login' }));
    await waitFor(() => expect(get(notifications)).toHaveLength(1));
    await settled();
    await fireEvent.click(view.getByRole('tab', { name: 'Tokens' }));
    expect(view.getByRole('alert')).toHaveTextContent('tokens unreadable');
  });

  it('shows no login state on the cards after a failed token load', async () => {
    const oidc = installMock();
    oidcState.update((s) => ({ ...s, providers: [provider], tokens: { 'example-idp': { ...token, has_dpop: true } } }));
    oidc.ListProviders.mockResolvedValue([provider]);
    oidc.ListTokens.mockRejectedValue('tokens unreadable');
    const view = render(OIDC);
    await loaded(oidc);
    expect(view.getByText('Login state unknown')).toBeInTheDocument();
    expect(view.queryByText('Connected')).not.toBeInTheDocument();
    expect(view.queryByText('subject-1')).not.toBeInTheDocument();
    expect(view.queryByText('DPoP')).not.toBeInTheDocument();
    expect(view.queryByRole('button', { name: 'Refresh' })).not.toBeInTheDocument();
    // Whether there is a session is not known, so both changes are offered.
    await fireEvent.click(view.getByTitle('Actions'));
    expect(view.getAllByText('Login')).toHaveLength(2);
    expect(view.getByText('Logout')).toBeInTheDocument();
  });

  it('offers no script run after a failed provider load', async () => {
    const oidc = installMock();
    oidcState.update((s) => ({ ...s, providers: [provider] }));
    let fail: (reason: string) => void = () => {};
    oidc.ListProviders.mockReturnValue(new Promise((_resolve, reject) => { fail = reject; }));
    const view = render(OIDC);
    await waitFor(() => expect(oidc.ListProviders).toHaveBeenCalled());
    // The dialog that is open while the list loads goes away with the list.
    await fireEvent.click(view.getByRole('button', { name: 'Run Script' }));
    expect(view.getByRole('dialog')).toBeInTheDocument();
    fail('providers unreadable');
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    await loaded(oidc);
    expect(view.getByRole('button', { name: 'Run Script' })).toBeDisabled();
    await fireEvent.click(view.getByRole('tab', { name: 'Scripts' }));
    expect(view.getByRole('button', { name: 'Open Script Runner' })).toBeDisabled();
  });

  it.each([
    ['failed exec shows an error', () => Promise.reject('no stored tokens'), 'no stored tokens'],
    ['exec without a result shows an error', () => Promise.resolve(null), 'The script did not run.'],
  ])('%s', async (_name, execute, message) => {
    const oidc = { ...installMock(), ExecuteScript: vi.fn().mockImplementation(execute) };
    (window as any).go.services.OIDCService = oidc;
    oidc.ListProviders.mockResolvedValue([{ ...provider, exec: 'echo hello' }]);
    oidc.ListTokens.mockResolvedValue([token]);
    const view = render(OIDC);
    await loaded(oidc);
    await fireEvent.click(await view.findByTitle('Actions'));
    await fireEvent.click(await view.findByText('Run Exec'));
    const dialog = within(await view.findByRole('dialog'));
    await fireEvent.click(dialog.getByRole('button', { name: 'Run' }));
    expect(await dialog.findByText(message)).toBeVisible();
    expect(oidc.ExecuteScript).toHaveBeenCalledWith('example-idp', 'echo hello');
    expect(dialog.getByRole('button', { name: 'Run' })).toBeEnabled();
  });

  it('adds a provider with the values of the dialog', async () => {
    const oidc = installMock();
    const view = render(OIDC);
    await loaded(oidc);
    await addThroughDialog(view);
    await waitFor(() => expect(oidc.AddProvider).toHaveBeenCalledTimes(1));
    expect(oidc.AddProvider.mock.calls[0]).toStrictEqual([{
      name: 'new-idp',
      type: 'oidc',
      issuer: 'https://new.test',
      client_id: 'client-2',
      redirect_url: 'http://localhost:8085/callback',
      scopes: ['openid', 'profile', 'email', 'offline_access'],
      auto_refresh: 0,
      background: false,
    }]);
    expect(await view.findByText('new-idp')).toBeInTheDocument();
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('loads the providers again after an add that follows a failed load', async () => {
    const oidc = installMock();
    oidc.ListProviders.mockRejectedValueOnce('providers unreadable')
      .mockResolvedValue([provider, { ...provider, name: 'new-idp' }]);
    const view = render(OIDC);
    await loaded(oidc);
    await addThroughDialog(view);
    expect(await view.findByText('new-idp')).toBeInTheDocument();
    expect(view.getByText('example-idp')).toBeInTheDocument();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows the error of a refused save and keeps the dialog open', async () => {
    const oidc = installMock();
    oidc.AddProvider.mockRejectedValue('provider already exists');
    const view = render(OIDC);
    await loaded(oidc);
    await addThroughDialog(view);
    // The app shell renders the notifications, so the view test reads the store.
    await waitFor(() => expect(get(notifications)).toHaveLength(1));
    expect(get(notifications)[0]).toMatchObject({ type: 'error', message: 'Failed to add provider' });
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(view.queryByText('new-idp')).not.toBeInTheDocument();
  });
});
