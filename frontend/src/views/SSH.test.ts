import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { notifications } from '$lib/stores/notifications';
import Modal from '$lib/components/Modal.svelte';
import SSH from './SSH.svelte';

/** Terminal clients the view opened, so a test can end a session. */
const consoleClients = vi.hoisted(() => [] as { onClose: () => void }[]);

vi.mock('@go-xkms/sdk/ssh-console', () => ({
  SSHConsoleClient: class {
    onClose = () => {};
    constructor() {
      consoleClients.push(this);
    }
    open() {}
    fit() {}
    dispose() {}
  },
}));

/** Installs a backend with one working, empty SSH store; a test overrides what it needs. */
function installMock() {
  const services = {
    SSHService: { ListKeys: vi.fn().mockResolvedValue([]) },
    SSHLocalService: {
      ListLocalKeys: vi.fn().mockResolvedValue([]),
      ListConfigHosts: vi.fn().mockResolvedValue([]),
    },
    SSHProfileService: {
      ListProfiles: vi.fn().mockResolvedValue([]),
      ListFolders: vi.fn().mockResolvedValue([]),
      RenameFolder: vi.fn().mockResolvedValue(undefined),
      DeleteFolder: vi.fn().mockResolvedValue(undefined),
    },
    SSHConsoleService: {
      ListSessions: vi.fn().mockResolvedValue([]),
      OpenProfileConsole: vi.fn(),
      SaveSession: vi.fn(),
      DeleteSession: vi.fn().mockResolvedValue(undefined),
    },
    SSHHostKeyService: {
      ListHostKeys: vi.fn().mockResolvedValue([]),
      RemoveHostKey: vi.fn().mockResolvedValue(null),
    },
    SSHAuthorizedKeyService: {
      ListAuthorizedKeys: vi.fn().mockResolvedValue([]),
      AddAuthorizedKey: vi.fn().mockResolvedValue(null),
      RemoveAuthorizedKey: vi.fn().mockResolvedValue(null),
    },
  };
  (window as any).go = { services };
  return services;
}

const profile = {
  id: 'p1',
  name: 'build',
  folder_path: '',
  host: 'build-server',
  port: 22,
  user: 'admin',
  key_name: '',
  console_mode: 'embedded',
  persist_session: true,
};

/** A promise the test resolves by hand. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

/** Lets every settled promise run its handlers. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

/** Renders the view with one persistent profile and opens its embedded console. */
async function openPersistentTab(backend: ReturnType<typeof installMock>) {
  backend.SSHProfileService.ListProfiles.mockResolvedValue([profile]);
  backend.SSHConsoleService.OpenProfileConsole.mockResolvedValue({ url: 'ws://127.0.0.1/1', token: '' });
  const view = render(SSH);
  await fireEvent.click(await view.findByTestId('ssh-connect-button'));
  await view.findByTestId('ssh-console-tab');
  await waitFor(() => expect(backend.SSHConsoleService.SaveSession).toHaveBeenCalledTimes(1));
  return view;
}

beforeEach(() => {
  consoleClients.length = 0;
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    disconnect() {}
  });
  // callBackendWithError logs each failure these tests provoke.
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  cleanup();
  delete (window as any).go;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('SSH view loads', () => {
  it('profile load failure shows an error', async () => {
    const backend = installMock();
    backend.SSHProfileService.ListProfiles.mockRejectedValue(new Error('store locked'));
    const view = render(SSH);
    expect(await view.findByTestId('ssh-load-error')).toHaveTextContent('Failed to load SSH profiles: store locked');
    expect(view.queryByText('No Profiles')).toBeNull();
  });

  it('folder load failure shows an error', async () => {
    const backend = installMock();
    backend.SSHProfileService.ListFolders.mockRejectedValue(new Error('store locked'));
    const view = render(SSH);
    expect(await view.findByTestId('ssh-load-error')).toHaveTextContent('Failed to load SSH folders: store locked');
    expect(view.queryByText('No Profiles')).toBeNull();
  });

  it('key load failure shows an error', async () => {
    const backend = installMock();
    backend.SSHService.ListKeys.mockRejectedValue(new Error('no backend'));
    const view = render(SSH);
    await fireEvent.click(view.getByTestId('ssh-tab-keys'));
    expect(await view.findByTestId('ssh-load-error')).toHaveTextContent('Failed to load SSH keys: no backend');
    expect(view.queryByTestId('ssh-empty-state')).toBeNull();

    backend.SSHService.ListKeys.mockResolvedValue([]);
    await fireEvent.click(view.getByTestId('ssh-load-retry'));
    expect(await view.findByText('No SSH Keys')).toBeInTheDocument();
    expect(view.queryByTestId('ssh-load-error')).toBeNull();
  });

  it('local key load failure shows an error', async () => {
    const backend = installMock();
    backend.SSHLocalService.ListLocalKeys.mockRejectedValue(new Error('agent gone'));
    const view = render(SSH);
    await fireEvent.click(view.getByTestId('ssh-tab-keys'));
    await fireEvent.click(view.getByTestId('ssh-key-source-local'));
    expect(await view.findByTestId('ssh-load-error')).toHaveTextContent('Failed to load local SSH keys: agent gone');
    expect(view.queryByTestId('ssh-empty-state')).toBeNull();

    backend.SSHLocalService.ListLocalKeys.mockResolvedValue([]);
    await fireEvent.click(view.getByTestId('ssh-load-retry'));
    expect(await view.findByText('No Local Keys')).toBeInTheDocument();
    expect(view.queryByTestId('ssh-load-error')).toBeNull();
  });

  it('a retry after a profile load failure shows the empty state', async () => {
    const backend = installMock();
    backend.SSHProfileService.ListProfiles.mockRejectedValueOnce(new Error('store locked'));
    const view = render(SSH);
    await fireEvent.click(await view.findByTestId('ssh-load-retry'));
    expect(await view.findByText('No Profiles')).toBeInTheDocument();
    await waitFor(() => expect(view.queryByTestId('ssh-load-error')).toBeNull());
  });
});

describe('SSH view folders', () => {
  it('a deleted folder is gone after the reload', async () => {
    const backend = installMock();
    backend.SSHProfileService.ListFolders.mockResolvedValue(['Home', 'Work']);
    const view = render(SSH);
    await fireEvent.click(await view.findByLabelText('Folder options for Work'));
    await fireEvent.click(view.getByRole('menuitem', { name: 'Delete' }));

    backend.SSHProfileService.ListFolders.mockResolvedValue(['Home']);
    await fireEvent.click(view.getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(view.queryByLabelText('Folder options for Work')).toBeNull());
    expect(backend.SSHProfileService.DeleteFolder).toHaveBeenCalledWith('Work');
    expect(view.getByLabelText('Folder options for Home')).toBeInTheDocument();
  });

  it('the old name of a renamed folder is gone after the reload', async () => {
    const backend = installMock();
    backend.SSHProfileService.ListFolders.mockResolvedValue(['Work']);
    const view = render(SSH);
    await fireEvent.click(await view.findByLabelText('Folder options for Work'));
    await fireEvent.click(view.getByRole('menuitem', { name: 'Rename' }));

    backend.SSHProfileService.ListFolders.mockResolvedValue(['Office']);
    await fireEvent.input(view.getByLabelText('New Name'), { target: { value: 'Office' } });
    await fireEvent.click(view.getByRole('button', { name: 'Rename' }));
    expect(await view.findByLabelText('Folder options for Office')).toBeInTheDocument();
    expect(backend.SSHProfileService.RenameFolder).toHaveBeenCalledWith('Work', 'Office');
    expect(view.queryByLabelText('Folder options for Work')).toBeNull();
  });
});

describe('SSH view host keys and authorized keys', () => {
  const pin = {
    host: 'bastion.example.com',
    fingerprint: 'SHA256:pin',
    algorithm: 'ssh-ed25519',
    source: 'tofu',
    added_at: '2026-01-01T00:00:00Z',
  };
  const line = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 ci-runner';
  const authorized = { name: 'ci-runner', line, fingerprint: 'SHA256:ci', algorithm: 'ssh-ed25519' };
  const messages = () => get(notifications).map((n) => JSON.stringify(n)).join('\n');

  it('lists and removes host key pins', async () => {
    const backend = installMock();
    const { ListHostKeys, RemoveHostKey } = backend.SSHHostKeyService;
    ListHostKeys.mockResolvedValue([pin]);
    const view = render(SSH);
    await fireEvent.click(view.getByTestId('ssh-tab-host-keys'));
    const row = await view.findByTestId('ssh-host-key-row');
    expect(row).toHaveTextContent('bastion.example.com');
    expect(row).toHaveTextContent('ssh-ed25519');
    expect(row).toHaveTextContent('SHA256:pin');

    await fireEvent.click(view.getByRole('button', { name: 'Remove' }));
    expect(await view.findByRole('heading', { name: 'Remove Host Key' })).toBeInTheDocument();
    expect(RemoveHostKey).not.toHaveBeenCalled();
    await fireEvent.click(view.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(view.queryByRole('heading', { name: 'Remove Host Key' })).toBeNull());
    expect(RemoveHostKey).not.toHaveBeenCalled();

    await fireEvent.click(view.getByRole('button', { name: 'Remove' }));
    await view.findByRole('heading', { name: 'Remove Host Key' });
    ListHostKeys.mockResolvedValue([]);
    await fireEvent.click(view.getAllByRole('button', { name: 'Remove' }).at(-1)!);
    expect(await view.findByText('No Host Keys')).toBeInTheDocument();
    expect(RemoveHostKey).toHaveBeenCalledExactlyOnceWith('bastion.example.com');
    expect(view.queryByTestId('ssh-host-key-row')).toBeNull();
  });

  it('lists, adds and removes authorized keys', async () => {
    const backend = installMock();
    const { ListAuthorizedKeys, AddAuthorizedKey, RemoveAuthorizedKey } = backend.SSHAuthorizedKeyService;
    const view = render(SSH);
    await fireEvent.click(view.getByTestId('ssh-tab-authorized-keys'));
    expect(await view.findByText('No Authorized Keys')).toBeInTheDocument();

    // A refused key shows the reason and keeps what was typed.
    await fireEvent.click(view.getByTestId('ssh-authorized-key-add'));
    const name = await view.findByLabelText('Name') as HTMLInputElement;
    const text = view.getByLabelText('Public key') as HTMLTextAreaElement;
    await fireEvent.input(name, { target: { value: 'ci-runner' } });
    await fireEvent.input(text, { target: { value: `${line}\nsecond line` } });
    AddAuthorizedKey.mockRejectedValueOnce('only one key can be added at a time');
    await fireEvent.click(view.getByRole('button', { name: 'Add' }));
    expect(await view.findByTestId('ssh-authorized-key-error'))
      .toHaveTextContent('only one key can be added at a time');
    expect(AddAuthorizedKey).toHaveBeenLastCalledWith('ci-runner', `${line}\nsecond line`);
    expect(name.value).toBe('ci-runner');
    expect(text.value).toBe(`${line}\nsecond line`);

    ListAuthorizedKeys.mockResolvedValue([authorized]);
    await fireEvent.input(text, { target: { value: line } });
    await fireEvent.click(view.getByRole('button', { name: 'Add' }));
    const row = await view.findByTestId('ssh-authorized-key-row');
    expect(AddAuthorizedKey).toHaveBeenLastCalledWith('ci-runner', line);
    expect(row).toHaveTextContent('ci-runner');
    expect(row).toHaveTextContent('ssh-ed25519');
    expect(row).toHaveTextContent('SHA256:ci');
    await waitFor(() => expect(view.queryByRole('heading', { name: 'Add Authorized Key' })).toBeNull());

    // A removal that fails keeps the question open with the reason.
    await fireEvent.click(view.getByRole('button', { name: 'Remove' }));
    await view.findByRole('heading', { name: 'Remove Authorized Key' });
    expect(RemoveAuthorizedKey).not.toHaveBeenCalled();
    const confirm = view.getAllByRole('button', { name: 'Remove' }).at(-1)!;
    RemoveAuthorizedKey.mockRejectedValueOnce(`store refused ${line}`);
    await fireEvent.click(confirm);
    expect(await view.findByTestId('ssh-authorized-key-remove-error')).toHaveTextContent('store refused');

    ListAuthorizedKeys.mockResolvedValue([]);
    await fireEvent.click(confirm);
    expect(await view.findByText('No Authorized Keys')).toBeInTheDocument();
    expect(RemoveAuthorizedKey).toHaveBeenLastCalledWith('ci-runner');

    // The key line stands in no notification and no log.
    expect(messages()).not.toContain('AAAAC3NzaC1lZDI1NTE5');
    expect(JSON.stringify(vi.mocked(console.error).mock.calls)).not.toContain('AAAAC3NzaC1lZDI1NTE5');
  });

  it.each([
    {
      tab: 'ssh-tab-host-keys', what: 'host keys', empty: 'No Host Keys',
      list: (b: ReturnType<typeof installMock>) => b.SSHHostKeyService.ListHostKeys,
    },
    {
      tab: 'ssh-tab-authorized-keys', what: 'authorized keys', empty: 'No Authorized Keys',
      list: (b: ReturnType<typeof installMock>) => b.SSHAuthorizedKeyService.ListAuthorizedKeys,
    },
  ])('shows a store error and not an empty list: $what', async ({ tab, what, empty, list }) => {
    const load = list(installMock());
    load.mockRejectedValue(new Error('store locked'));
    const view = render(SSH);
    await fireEvent.click(view.getByTestId(tab));
    expect(await view.findByTestId('ssh-load-error')).toHaveTextContent(`Failed to load ${what}: store locked`);
    expect(view.queryByText(empty)).toBeNull();

    load.mockResolvedValue([]);
    await fireEvent.click(view.getByTestId('ssh-load-retry'));
    expect(await view.findByText(empty)).toBeInTheDocument();
    expect(view.queryByTestId('ssh-load-error')).toBeNull();
  });
});

describe('SSH view "Delete Folder" dialog', () => {
  const renderSSH = () => render(SSH);
  type View = ReturnType<typeof renderSSH>;

  const isOpen = (view: View) => view.queryByRole('heading', { name: 'Delete Folder' }) !== null;

  async function openMenuItem(view: View) {
    await fireEvent.click(await view.findByLabelText('Folder options for Work'));
    await fireEvent.click(view.getByRole('menuitem', { name: 'Delete' }));
    await waitFor(() => expect(isOpen(view)).toBe(true));
  }

  async function openConfirmation() {
    const backend = installMock();
    backend.SSHProfileService.ListFolders.mockResolvedValue(['Work']);
    const view = renderSSH();
    await openMenuItem(view);
    return { view, remove: backend.SSHProfileService.DeleteFolder };
  }

  it('gets Escape before a dialog that was opened earlier', async () => {
    const earlierClose = vi.fn();
    render(Modal, { props: { open: true, title: 'Earlier dialog' }, events: { close: earlierClose } });
    const { view } = await openConfirmation();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(earlierClose).not.toHaveBeenCalled();

    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(earlierClose).toHaveBeenCalledOnce();
  });

  it.each([
    { name: 'Escape', act: () => fireEvent.keyDown(window, { key: 'Escape' }) },
    { name: 'the backdrop', act: () => fireEvent.click(document.querySelector('.modal-backdrop') as HTMLElement) },
    { name: 'Cancel', act: (view: View) => fireEvent.click(view.getByRole('button', { name: 'Cancel' })) },
  ])('is closed by $name, deletes nothing, and opens again', async ({ act }) => {
    const { view, remove } = await openConfirmation();
    await act(view);
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(remove).not.toHaveBeenCalled();

    await openMenuItem(view);
  });

  it('deletes once and stays open until that is done', async () => {
    const { view, remove } = await openConfirmation();
    const pending = deferred<undefined>();
    remove.mockReturnValue(pending.promise);
    const confirm = view.getByRole('button', { name: 'Delete' });

    await fireEvent.click(confirm);
    expect(confirm).toBeDisabled();
    expect(view.getByRole('button', { name: 'Cancel' })).toBeDisabled();
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(isOpen(view)).toBe(true);

    pending.resolve(undefined);
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(remove).toHaveBeenCalledOnce();
    expect(remove).toHaveBeenCalledWith('Work');
  });
});

describe('SSH view sessions', () => {
  it.each(['ssh-console-tab-close', 'ssh-console-close'])(
    'closing a tab during save removes the session (%s)',
    async (closeButton) => {
      const backend = installMock();
      const save = deferred<{ id: string; title: string }>();
      backend.SSHConsoleService.SaveSession.mockReturnValue(save.promise);
      const view = await openPersistentTab(backend);

      await fireEvent.click(view.getByTestId(closeButton));
      expect(view.queryByTestId('ssh-console-tab')).toBeNull();
      expect(backend.SSHConsoleService.DeleteSession).not.toHaveBeenCalled();

      save.resolve({ id: 'new-id', title: 'admin@build-server' });
      await waitFor(() => expect(backend.SSHConsoleService.DeleteSession).toHaveBeenCalledWith('new-id'));
    },
  );

  it('a tab that stays open keeps its saved session until it is closed', async () => {
    const backend = installMock();
    backend.SSHConsoleService.SaveSession.mockResolvedValue({ id: 'new-id', title: 'admin@build-server' });
    const view = await openPersistentTab(backend);
    await settle();
    expect(backend.SSHConsoleService.DeleteSession).not.toHaveBeenCalled();

    await fireEvent.click(view.getByTestId('ssh-console-tab-close'));
    expect(backend.SSHConsoleService.DeleteSession).toHaveBeenCalledWith('new-id');
  });

  it('a session saved during a reconnect keeps its new id', async () => {
    const backend = installMock();
    const save = deferred<{ id: string; title: string }>();
    backend.SSHConsoleService.SaveSession.mockReturnValue(save.promise);
    const view = await openPersistentTab(backend);
    consoleClients[0].onClose();

    const reopened = deferred<{ url: string; token: string }>();
    backend.SSHConsoleService.OpenProfileConsole.mockReturnValue(reopened.promise);
    await fireEvent.click(await view.findByTestId('ssh-console-tab-reconnect'));
    save.resolve({ id: 'new-id', title: 'admin@build-server' });
    await settle();
    reopened.resolve({ url: 'ws://127.0.0.1/2', token: '' });

    await waitFor(() => expect(backend.SSHConsoleService.SaveSession).toHaveBeenCalledTimes(2));
    expect(backend.SSHConsoleService.SaveSession).toHaveBeenLastCalledWith(
      expect.objectContaining({ id: 'new-id', profile_id: 'p1' }),
    );
    await settle();
    expect(backend.SSHConsoleService.DeleteSession).not.toHaveBeenCalled();
  });

  /** Opens a restored tab's reconnect and returns the console it waits for. */
  async function reconnectRestoredTab(backend: ReturnType<typeof installMock>) {
    backend.SSHConsoleService.ListSessions.mockResolvedValue([{ id: 'old-id', title: 'build', profile_id: 'p1' }]);
    const reopened = deferred<{ url: string; token: string } | null>();
    backend.SSHConsoleService.OpenProfileConsole.mockReturnValue(reopened.promise);
    const view = render(SSH);
    await fireEvent.click(await view.findByTestId('ssh-console-tab-reconnect'));
    return { view, reopened };
  }

  it('a tab closed during a reconnect is not saved again', async () => {
    const backend = installMock();
    const { view, reopened } = await reconnectRestoredTab(backend);
    await fireEvent.click(view.getByTestId('ssh-console-tab-close'));
    expect(backend.SSHConsoleService.DeleteSession).toHaveBeenCalledWith('old-id');

    reopened.resolve({ url: 'ws://127.0.0.1/2', token: '' });
    await settle();
    expect(backend.SSHConsoleService.SaveSession).not.toHaveBeenCalled();
    expect(view.queryByTestId('ssh-console-tab')).toBeNull();
  });

  it('a tab closed while its reconnect is saved removes the session', async () => {
    const backend = installMock();
    const save = deferred<{ id: string; title: string }>();
    backend.SSHConsoleService.SaveSession.mockReturnValue(save.promise);
    const { view, reopened } = await reconnectRestoredTab(backend);
    reopened.resolve({ url: 'ws://127.0.0.1/2', token: '' });
    await waitFor(() => expect(backend.SSHConsoleService.SaveSession).toHaveBeenCalledTimes(1));

    await fireEvent.click(view.getByTestId('ssh-console-tab-close'));
    expect(backend.SSHConsoleService.DeleteSession).toHaveBeenCalledTimes(1);
    save.resolve({ id: 'old-id', title: 'build' });
    await waitFor(() => expect(backend.SSHConsoleService.DeleteSession).toHaveBeenCalledTimes(2));
    expect(backend.SSHConsoleService.DeleteSession).toHaveBeenLastCalledWith('old-id');
  });

  it('a failed reconnect names the open tab', async () => {
    const backend = installMock();
    const { view, reopened } = await reconnectRestoredTab(backend);
    reopened.resolve(null);
    await waitFor(() =>
      expect(get(notifications).map((n) => n.message)).toContain('Failed to reconnect "build"'));
    expect(view.getByTestId('ssh-console-tab')).toBeInTheDocument();
    expect(backend.SSHConsoleService.SaveSession).not.toHaveBeenCalled();
  });
});
