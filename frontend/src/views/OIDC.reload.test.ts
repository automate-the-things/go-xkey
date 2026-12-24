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
    const fail = vi.fn(async () => {
      providers = [provider('beta')];
      tokens = null;
      refreshes = [];
      throw new Error('save failed');
    });
    svc = {
      GetTemplates: vi.fn(async () => [
        { name: 'custom', description: '', issuer: '', scopes: [], requires_region: false, requires_issuer: true, type: 'oidc', dpop: false },
      ]),
      GetProviders: vi.fn(async () => providers),
      GetAllTokens: vi.fn(async () => tokens),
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

  it('keeps the tokens on show when they cannot be read', async () => {
    await openView();
    svc.GetAllTokens.mockRejectedValue(new Error('not available'));
    await chooseAction('alpha', 'Delete');
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await vi.waitFor(() => expect(get(oidcState).refreshStatus).toEqual({}));
    expect(Object.keys(get(oidcState).tokens)).toEqual(['alpha', 'beta']);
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
