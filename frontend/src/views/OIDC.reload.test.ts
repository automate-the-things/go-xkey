import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup, fireEvent, screen, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import OIDC from './OIDC.svelte';
import { oidcState } from '$lib/stores/oidc';
import { notificationsState } from '$lib/stores/notifications';
import type { OIDCProviderEntry, OIDCRefreshStatus, OIDCTokenInfo } from '$lib/api/backend';

function provider(name: string): OIDCProviderEntry {
  return {
    name, type: 'oidc', issuer: `https://${name}.example.com`, client_id: `${name}-client`,
    redirect_url: 'http://localhost:8085/callback', scopes: ['openid'], auto_refresh: 3600, background: false,
  };
}

function token(name: string): OIDCTokenInfo {
  return {
    provider: name, issuer: `https://${name}.example.com`, subject: '', email: '', name: '',
    expires_at: '', expires_in: 3600, scopes: [], is_expired: false, has_refresh: true, has_dpop: false,
  };
}

function refresh(name: string): OIDCRefreshStatus {
  return { provider: name, running: true, refresh_count: 0 };
}

/**
 * A change that fails can still have changed what the service holds. The view
 * must then show the providers, the tokens and the refreshes of the service.
 */
describe('OIDC view after a failed change', () => {
  let providers: OIDCProviderEntry[];
  let tokens: OIDCTokenInfo[] | null;
  let refreshes: OIDCRefreshStatus[];
  let svc: Record<string, ReturnType<typeof vi.fn>>;

  function resetStores(): void {
    oidcState.set({ providers: [], tokens: {}, refreshStatus: {}, loading: false, searchQuery: '' });
    notificationsState.set({ items: [] });
  }

  beforeEach(() => {
    resetStores();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    providers = [provider('alpha'), provider('beta')];
    tokens = [token('alpha'), token('beta')];
    refreshes = [refresh('alpha'), refresh('beta')];
    // Every change fails, and leaves only "beta", without a token or refresh.
    // The service lists no tokens then.
    const fail = vi.fn(async () => {
      providers = [provider('beta')];
      tokens = [];
      refreshes = [];
      throw new Error('save failed');
    });
    svc = {
      GetTemplates: vi.fn(async () => [
        { name: 'custom', description: '', issuer: '', scopes: [], requires_region: false, requires_issuer: true, type: 'oidc', dpop: false },
      ]),
      ListProviders: vi.fn(async () => providers),
      ListTokens: vi.fn(async () => tokens),
      GetAllRefreshStatus: vi.fn(async () => refreshes),
      AddProvider: fail,
      UpdateProvider: fail,
      DeleteProvider: fail,
      StartAutoRefresh: vi.fn(async () => {
        throw new Error('oidc_service: sign in to AWS again to start auto-refresh');
      }),
    };
    (window as any).go = { services: { OIDCService: svc } };
  });

  afterEach(() => {
    cleanup();
    delete (window as any).go;
    resetStores();
    vi.restoreAllMocks();
  });

  async function openView(): Promise<void> {
    render(OIDC);
    await vi.waitFor(() => {
      expect(Object.keys(get(oidcState).refreshStatus)).toEqual(['alpha', 'beta']);
      expect(screen.getByText('alpha')).toBeInTheDocument();
    });
  }

  async function chooseAction(name: string, action: string): Promise<void> {
    const card = screen.getByText(name).closest('.card-root') as HTMLElement;
    await fireEvent.click(within(card).getByTitle('Actions'));
    await fireEvent.click(within(card).getByText(action));
  }

  function errors(): string[] {
    return get(notificationsState).items.filter((n) => n.type === 'error').map((n) => n.message);
  }

  async function expectReloaded(message: string): Promise<void> {
    await vi.waitFor(() => {
      const state = get(oidcState);
      expect(state.providers.map((p) => p.name)).toEqual(['beta']);
      expect(state.tokens).toEqual({});
      expect(state.refreshStatus).toEqual({});
      expect(state.loading).toBe(false);
    });
    expect(errors()).toEqual([message]);
    expect(screen.queryByText('alpha')).not.toBeInTheDocument();
  }

  it('reloads after a failed add', async () => {
    await openView();
    await fireEvent.click(screen.getByRole('button', { name: 'Add Provider' }));
    const dialog = screen.getByRole('dialog');
    await fireEvent.click(within(dialog).getByText('Custom'));
    await fireEvent.input(within(dialog).getByPlaceholderText('my-provider'), { target: { value: 'gamma' } });
    await fireEvent.input(within(dialog).getByPlaceholderText('https://accounts.google.com'), { target: { value: 'https://gamma.example.com' } });
    await fireEvent.input(within(dialog).getByPlaceholderText('your-client-id'), { target: { value: 'gamma-client' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add Provider' }));

    await expectReloaded('Failed to add provider');
    expect(svc.AddProvider).toHaveBeenCalledTimes(1);
  });

  it('reloads after a failed edit', async () => {
    await openView();
    await chooseAction('alpha', 'Edit');
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Save Changes' }));

    await expectReloaded('Failed to update provider');
  });

  it('reloads after a failed delete', async () => {
    await openView();
    await chooseAction('alpha', 'Delete');
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await expectReloaded('Failed to delete provider');
  });

  it.each([
    ['the service answers null', async () => null, []],
    ['the call fails', async () => { throw new Error('not available'); }, ['beta']],
  ])('shows the tokens that are left when %s', async (_name, answer, kept) => {
    await openView();
    svc.ListTokens.mockImplementation(answer);
    await chooseAction('alpha', 'Delete');
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await vi.waitFor(() => expect(get(oidcState).refreshStatus).toEqual({}));
    expect(Object.keys(get(oidcState).tokens)).toEqual(kept);
  });

  it('keeps all tokens when neither the providers nor the tokens can be read', async () => {
    await openView();
    const fail = async () => { throw new Error('not available'); };
    svc.ListProviders.mockImplementation(fail);
    svc.ListTokens.mockImplementation(fail);
    await chooseAction('alpha', 'Delete');
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await vi.waitFor(() => expect(get(oidcState).refreshStatus).toEqual({}));
    expect(Object.keys(get(oidcState).tokens)).toEqual(['alpha', 'beta']);
  });

  it.each([
    ['running', ['alpha', 'beta']],
    ['stopped', ['beta']],
  ])('offers only what AWS supports on its card, auto-refresh %s', async (_name, running) => {
    providers = [
      { ...provider('alpha'), type: 'aws', exec: 'true' },
      { ...provider('beta'), exec: 'true' },
    ];
    refreshes = running.map(refresh);
    render(OIDC);
    await vi.waitFor(() => {
      expect(Object.keys(get(oidcState).refreshStatus)).toEqual(running);
      expect(screen.getByText('alpha')).toBeInTheDocument();
    });
    const actions = async (name: string): Promise<string[]> => {
      const card = screen.getByText(name).closest('.card-root') as HTMLElement;
      await fireEvent.click(within(card).getByTitle('Actions'));
      const names = within(card).getAllByRole('button').map((b) => b.textContent?.trim() ?? '');
      return names.filter((n) => n !== '');
    };

    const stop = running.includes('alpha') ? ['Stop Auto'] : [];
    expect(await actions('alpha')).toEqual([...stop, 'Logout', 'Edit', 'Delete']);
    expect(await actions('beta')).toEqual(
      ['Refresh', 'View Token', 'Run Exec', 'Stop Auto', 'Logout', 'Edit', 'Delete', 'Refresh', 'Token']);
  });

  it('offers only a logout for an AWS sign-in in the Tokens tab', async () => {
    providers = [{ ...provider('alpha'), type: 'aws' }, provider('beta')];
    await openView();
    await fireEvent.click(screen.getByRole('tab', { name: 'Tokens' }));
    const actions = (name: string): string[] => {
      const card = screen.getByText(name).closest('.token-card') as HTMLElement;
      return within(card).getAllByRole('button').map((b) => b.textContent?.trim() ?? '');
    };

    expect(actions('alpha')).toEqual(['Logout']);
    expect(actions('beta')).toEqual(['Refresh', 'View JSON', 'Logout']);
  });

  it('keeps an AWS session on its card after a failed edit of another provider', async () => {
    providers = [{ ...provider('alpha'), type: 'aws' }, provider('beta')];
    svc.UpdateProvider = vi.fn(async () => {
      tokens = [token('alpha')];
      refreshes = [refresh('alpha')];
      throw new Error('save failed');
    });
    await openView();
    await chooseAction('beta', 'Edit');
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Save Changes' }));
    await vi.waitFor(() => {
      expect(Object.keys(get(oidcState).tokens)).toEqual(['alpha']);
      expect(Object.keys(get(oidcState).refreshStatus)).toEqual(['alpha']);
    });

    const card = screen.getByText('alpha').closest('.card-root') as HTMLElement;
    await fireEvent.click(within(card).getByTitle('Actions'));
    expect(within(card).getByText('Logout')).toBeInTheDocument();
    expect(within(card).getByText('Stop Auto')).toBeInTheDocument();
    expect(within(card).queryByText('Login')).not.toBeInTheDocument();
  });

  it('shows the sessions that are left after an edit', async () => {
    svc.UpdateProvider = vi.fn(async () => {
      tokens = [token('beta')];
      refreshes = [refresh('beta')];
    });
    await openView();
    await chooseAction('alpha', 'Edit');
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Save Changes' }));

    await vi.waitFor(() => {
      expect(Object.keys(get(oidcState).tokens)).toEqual(['beta']);
      expect(Object.keys(get(oidcState).refreshStatus)).toEqual(['beta']);
    });
    expect(errors()).toEqual([]);
  });

  it.each([
    ['Logout', 'Logout', 'Logout failed'],
    ['Stop Auto', 'StopAutoRefresh', 'Failed to stop auto-refresh'],
  ])('shows the sessions that are left after a failed %s', async (action, method, message) => {
    svc[method] = vi.fn(async () => {
      tokens = [token('beta')];
      refreshes = [refresh('beta')];
      throw new Error('still running');
    });
    await openView();
    await chooseAction('alpha', action);

    await vi.waitFor(() => {
      expect(Object.keys(get(oidcState).tokens)).toEqual(['beta']);
      expect(Object.keys(get(oidcState).refreshStatus)).toEqual(['beta']);
    });
    expect(errors()).toEqual([message]);
  });

  it('shows the sessions that are left after a failed login', async () => {
    tokens = [token('beta')];
    svc.Login = vi.fn(async () => {
      refreshes = [refresh('beta')];
      return { success: false, error: 'provider was replaced' };
    });
    await openView();
    const card = screen.getByText('alpha').closest('.card-root') as HTMLElement;
    await fireEvent.click(within(card).getByRole('button', { name: 'Login' }));

    await vi.waitFor(() => expect(Object.keys(get(oidcState).refreshStatus)).toEqual(['beta']));
    expect(errors()).toEqual(['provider was replaced']);
  });

  it('shows why an auto-refresh did not start', async () => {
    refreshes = [];
    render(OIDC);
    await vi.waitFor(() => {
      expect(Object.keys(get(oidcState).tokens)).toEqual(['alpha', 'beta']);
      expect(screen.getByText('alpha')).toBeInTheDocument();
    });
    await chooseAction('alpha', 'Auto Refresh');

    await vi.waitFor(() =>
      expect(errors()).toEqual(['oidc_service: sign in to AWS again to start auto-refresh']));
  });
});
