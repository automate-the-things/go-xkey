import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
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
});
