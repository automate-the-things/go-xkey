import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import SSH from './SSH.svelte';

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

beforeEach(() => {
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
