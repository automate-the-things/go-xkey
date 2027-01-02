import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import Passwords from './Passwords.svelte';
import Modal from '$lib/components/Modal.svelte';
import Toast from '$lib/components/Toast.svelte';
import { clearAllNotifications, notificationsState } from '$lib/stores/notifications';
import { get } from 'svelte/store';

/**
 * The Passwords view passes the version of an entry that the user has loaded to
 * the backend, which refuses a change of another version. The user has to see
 * why: Toast shows the notifications, like in the app.
 */

const loadedAt = '2026-01-02T03:04:05.123456789Z';
const changedAt = '2026-01-02T03:05:06.987654321Z';
const reload = 'the entry was changed or replaced after it was loaded; load it again and repeat the change';

const mail = {
  id: '0123456789abcdef',
  name: 'mail',
  title: 'Mail',
  username: 'user',
  password: 'old-password',
  url: '',
  notes: '',
  folder_path: 'Work',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: loadedAt,
  is_expired: false,
  days_until_expiry: -1,
  read_only: false,
};

function installMock() {
  const passwords = {
    ListPasswords: vi.fn().mockResolvedValue([mail]),
    ListFolders: vi.fn().mockResolvedValue(['Work']),
    UpdatePassword: vi.fn().mockResolvedValue(undefined),
    DeletePassword: vi.fn().mockResolvedValue(undefined),
    RenameFolder: vi.fn().mockResolvedValue(undefined),
    DeleteFolder: vi.fn().mockResolvedValue(undefined),
    OpenBackupFileDialog: vi.fn(),
    RestorePasswords: vi.fn().mockResolvedValue(2),
  };
  (window as any).go = {
    services: {
      AppService: { GetConfig: vi.fn().mockResolvedValue({ clipboard_timeout: 30 }) },
      TeamService: { ListTeams: vi.fn().mockResolvedValue([]) },
      StaticPasswordService: passwords,
    },
  };
  return passwords;
}

function renderView() {
  render(Toast);
  return render(Passwords);
}

type View = ReturnType<typeof renderView>;

async function openEditDialog(view: View) {
  await fireEvent.click(await view.findByText('Mail'));
  await fireEvent.click(await view.findByRole('button', { name: 'Edit' }));
  return view.findByRole('dialog');
}

async function confirmDelete(view: View) {
  await fireEvent.click(await view.findByTitle('Delete'));
  const dialog = await view.findByRole('dialog');
  await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
}

async function clickFolderMenu(view: View, item: string) {
  await fireEvent.click(await view.findByRole('button', { name: 'Folder options for Work' }));
  await fireEvent.click(await view.findByRole('menuitem', { name: item }));
}

async function openFolderMenu(view: View, item: string) {
  await clickFolderMenu(view, item);
  return view.findByRole('dialog');
}

async function openRestoreDialog(view: View, file: string) {
  (window as any).go.services.StaticPasswordService.OpenBackupFileDialog.mockResolvedValue(file);
  await fireEvent.click(await view.findByRole('button', { name: 'Restore' }));
  const dialog = await view.findByRole('dialog');
  await fireEvent.click(within(dialog).getByRole('button', { name: 'Browse' }));
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Import' })).toBeEnabled());
  return dialog;
}

// Wails rejects a call with the text of the Go error. The notification has to
// stay until the user closes it, so it has no time after which it disappears.
async function expectNotification(view: View, ...texts: string[]) {
  const alert = await view.findByRole('alert');
  for (const text of texts) {
    expect(alert).toHaveTextContent(text);
  }
  expect(get(notificationsState).items.map((n) => n.dismissAfterMs)).toEqual([0]);
}

afterEach(() => {
  cleanup();
  clearAllNotifications();
  delete (window as any).go;
  vi.restoreAllMocks();
});

// Each dialog that asks before something is deleted: how to open it, the
// backend method its Delete button calls, and with what.
const confirmations = [
  {
    title: 'Delete Password',
    method: 'DeletePassword',
    args: [mail.id, loadedAt],
    open: async (view: View) => {
      // A selected team hides the entries that are not shared with it.
      if (view.queryByRole('button', { name: 'Delete Ops' })) await fireEvent.click(view.getByText('Ops'));
      await fireEvent.click(await view.findByTitle('Delete'));
    },
  },
  {
    title: 'Delete Folder',
    method: 'DeleteFolder',
    args: ['Work'],
    open: (view: View) => clickFolderMenu(view, 'Delete'),
  },
  {
    title: 'Delete Team',
    method: 'DeleteTeam',
    args: ['Ops'],
    open: async (view: View) => {
      // A click on the selected team clears the selection.
      if (!view.queryByRole('button', { name: 'Delete Ops' })) await fireEvent.click(await view.findByText('Ops'));
      await fireEvent.click(await view.findByRole('button', { name: 'Delete Ops' }));
    },
  },
];

describe.each(confirmations)('The "$title" dialog', ({ title, method, args, open }) => {
  // Every method that deletes stays pending until the test ends it.
  async function openConfirmation() {
    let finish: () => void = () => {};
    const remove = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    installMock();
    const { StaticPasswordService, TeamService } = (window as any).go.services;
    TeamService.ListTeams.mockResolvedValue([{ id: 1, name: 'Ops', owner_id: 'owner', members: [] }]);
    (method in StaticPasswordService ? StaticPasswordService : TeamService)[method] = remove;
    const view = renderView();
    await open(view);
    await view.findByRole('heading', { name: title });
    return { view, remove, finish: () => finish() };
  }

  const isOpen = (view: View) => view.queryByRole('heading', { name: title }) !== null;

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

    await open(view);
    await waitFor(() => expect(isOpen(view)).toBe(true));
  });

  it('deletes once and stays open until that is done', async () => {
    const { view, remove, finish } = await openConfirmation();
    const dialog = view.getByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Delete' });

    await fireEvent.click(confirm);
    expect(confirm).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(isOpen(view)).toBe(true);

    finish();
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(remove).toHaveBeenCalledOnce();
    expect(remove).toHaveBeenCalledWith(...args);
  });
});

describe('A deletion that runs', () => {
  const heading = (view: View, title: string) => view.queryByRole('heading', { name: title });
  const dialogOf = (view: View, title: string) => within(view.getByRole('dialog', { name: title }));
  const pairs = confirmations.flatMap((held) =>
    confirmations.filter((other) => other !== held).map((other) => ({ held, other, name: `${held.title}, ${other.title}` })),
  );

  it.each(pairs)('blocks only its own dialog: $name', async ({ held, other }) => {
    let finish: () => void = () => {};
    installMock();
    const { StaticPasswordService, TeamService } = (window as any).go.services;
    TeamService.ListTeams.mockResolvedValue([{ id: 1, name: 'Ops', owner_id: 'owner', members: [] }]);
    const service = held.method in StaticPasswordService ? StaticPasswordService : TeamService;
    service[held.method] = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    const view = renderView();

    await held.open(view);
    await view.findByRole('heading', { name: held.title });
    await fireEvent.click(dialogOf(view, held.title).getByRole('button', { name: 'Delete' }));

    const closers = [
      () => fireEvent.keyDown(window, { key: 'Escape' }),
      () => fireEvent.click(dialogOf(view, other.title).getByRole('button', { name: 'Cancel' })),
    ];
    for (const close of closers) {
      await other.open(view);
      await view.findByRole('heading', { name: other.title });
      await close();
      await waitFor(() => expect(heading(view, other.title)).toBeNull());

      expect(dialogOf(view, held.title).getByRole('button', { name: 'Cancel' })).toBeDisabled();
      await fireEvent.keyDown(window, { key: 'Escape' });
      expect(heading(view, held.title)).not.toBeNull();
    }

    await other.open(view);
    await view.findByRole('heading', { name: other.title });
    finish();
    await waitFor(() => expect(heading(view, held.title)).toBeNull());
    expect(heading(view, other.title)).not.toBeNull();
    expect(dialogOf(view, other.title).getByRole('button', { name: 'Cancel' })).toBeEnabled();
  });

  it('keeps its dialog when the deletion of another password is asked for', async () => {
    const passwords = installMock();
    passwords.ListPasswords.mockResolvedValue([mail, { ...mail, id: 'fedcba9876543210', name: 'bank', title: 'Bank' }]);
    passwords.DeletePassword.mockReturnValue(new Promise(() => {}));
    const view = renderView();
    await view.findByText('Bank');
    const [first, second] = view.getAllByTitle('Delete');
    await fireEvent.click(first);
    const dialog = await view.findByRole('dialog', { name: 'Delete Password' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
    const shown = dialog.textContent;

    await fireEvent.click(second);
    expect(dialog.textContent).toBe(shown);
  });
});

describe('A team save', () => {
  const ops = { id: 1, name: 'Ops', owner_id: 'owner', members: ['alice', 'bob'] };
  const messages = () => get(notificationsState).items.map(({ type, message }) => ({ type, message }));

  // The backend keeps the members; a change of one of the refused ones fails.
  function installTeams(teams: (typeof ops)[], refused: string[] = []) {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    installMock();
    let stored = teams;
    const change = (update: (members: string[], id: string) => string[]) =>
      vi.fn(async (name: string, id: string) => {
        if (refused.includes(id)) throw 'refused';
        stored = stored.map((t) => (t.name === name ? { ...t, members: update(t.members, id) } : t));
      });
    const service = {
      ListTeams: vi.fn(async () => stored),
      CreateTeam: vi.fn(async (name: string) => {
        const created = { id: 2, name, owner_id: 'owner', members: [] };
        stored = [...stored, created];
        return created;
      }),
      AddMember: change((members, id) => [...members, id]),
      RemoveMember: change((members, id) => members.filter((m) => m !== id)),
    };
    (window as any).go.services.TeamService = service;
    return service;
  }

  async function openTeam(view: View, button: string) {
    await fireEvent.click(await view.findByRole('button', { name: button }));
    return within(await view.findByRole('dialog'));
  }

  // Only the selected team has the button that manages it.
  async function manageOps(view: View) {
    if (!view.queryByRole('button', { name: 'Manage Ops' })) await fireEvent.click(await view.findByText('Ops'));
    return openTeam(view, 'Manage Ops');
  }

  async function addMembers(dialog: Awaited<ReturnType<typeof openTeam>>, ...ids: string[]) {
    for (const id of ids) {
      await fireEvent.input(dialog.getByPlaceholderText('User ID or username'), { target: { value: id } });
      await fireEvent.click(dialog.getByRole('button', { name: 'Add member' }));
    }
  }

  async function submit(dialog: Awaited<ReturnType<typeof openTeam>>, name: string) {
    await fireEvent.click(dialog.getByRole('button', { name }));
    await waitFor(() => expect(messages()).toHaveLength(1));
  }

  it('names the member that could not be added and saves the others', async () => {
    const service = installTeams([ops], ['carol']);
    const view = renderView();
    const dialog = await manageOps(view);
    await addMembers(dialog, 'carol', 'dave');
    await submit(dialog, 'Save');

    expect(messages()).toEqual([{ type: 'error', message: 'Team "Ops" not fully updated: could not add carol' }]);
    expect(service.AddMember.mock.calls).toEqual([['Ops', 'carol'], ['Ops', 'dave']]);
    await waitFor(() => expect(service.ListTeams).toHaveBeenCalledTimes(2));

    // The dialog shows what is stored, not what was asked for.
    const again = await manageOps(view);
    await waitFor(() => expect(again.getByText('dave')).toBeInTheDocument());
    expect(again.queryByText('carol')).toBeNull();
  });

  it('names the member that could not be removed and saves the others', async () => {
    const service = installTeams([ops], ['alice']);
    const view = renderView();
    const dialog = await manageOps(view);
    await fireEvent.click(dialog.getByRole('button', { name: 'Remove alice' }));
    await fireEvent.click(dialog.getByRole('button', { name: 'Remove bob' }));
    await submit(dialog, 'Save');

    expect(messages()).toEqual([{ type: 'error', message: 'Team "Ops" not fully updated: could not remove alice' }]);
    expect(service.RemoveMember.mock.calls).toEqual([['Ops', 'alice'], ['Ops', 'bob']]);
    await waitFor(() => expect(service.ListTeams).toHaveBeenCalledTimes(2));
  });

  it('names every failed member with what failed for it', async () => {
    installTeams([ops], ['alice', 'carol', 'dave']);
    const view = renderView();
    const dialog = await manageOps(view);
    await fireEvent.click(dialog.getByRole('button', { name: 'Remove alice' }));
    await addMembers(dialog, 'carol', 'dave');
    await submit(dialog, 'Save');

    expect(messages()).toEqual([
      { type: 'error', message: 'Team "Ops" not fully updated: could not add carol, dave; could not remove alice' },
    ]);
  });

  it('names the member that could not be added to a new team', async () => {
    const service = installTeams([], ['carol']);
    const view = renderView();
    const dialog = await openTeam(view, 'Create team');
    await fireEvent.input(dialog.getByPlaceholderText('e.g. Engineering'), { target: { value: 'Dev' } });
    await addMembers(dialog, 'carol', 'dave');
    await submit(dialog, 'Create');

    expect(messages()).toEqual([{ type: 'error', message: 'Team "Dev" created, but could not add carol' }]);
    expect(service.AddMember.mock.calls).toEqual([['Dev', 'carol'], ['Dev', 'dave']]);
    // The list shows the new team with the one member that is stored.
    const list = within(await view.findByRole('list', { name: 'Teams' }));
    expect(list.getByText('Dev')).toBeInTheDocument();
    expect(list.getByText('1')).toBeInTheDocument();
  });

  it('shows the success message when every member is saved', async () => {
    installTeams([ops]);
    const view = renderView();
    const dialog = await manageOps(view);
    await fireEvent.click(dialog.getByRole('button', { name: 'Remove alice' }));
    await addMembers(dialog, 'carol');
    await submit(dialog, 'Save');

    expect(messages()).toEqual([{ type: 'success', message: 'Team "Ops" updated' }]);
  });
});

describe('Passwords view', () => {
  it('shows why an update is refused and keeps the dialog with the loaded version', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const passwords = installMock();
    passwords.UpdatePassword.mockRejectedValue(reload);
    const view = renderView();
    const dialog = await openEditDialog(view);
    passwords.ListPasswords.mockResolvedValue([{ ...mail, password: 'new-password', updated_at: changedAt }]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));

    await expectNotification(view, 'Failed to update password "Mail"', reload);
    await waitFor(() => expect(passwords.ListPasswords).toHaveBeenCalledTimes(2));
    expect(view.getByRole('dialog')).toBeInTheDocument();

    // The dialog still holds the old values, so it must not pass the new version.
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(passwords.UpdatePassword).toHaveBeenCalledTimes(2));
    for (const call of passwords.UpdatePassword.mock.calls) {
      expect(call).toEqual([expect.objectContaining({ id: mail.id, password: 'old-password' }), loadedAt]);
    }
  });

  it('shows why a delete is refused and loads the entry again', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const passwords = installMock();
    passwords.DeletePassword.mockRejectedValueOnce(reload);
    const view = renderView();
    await view.findByText('Mail');
    passwords.ListPasswords.mockResolvedValue([{ ...mail, updated_at: changedAt }]);
    await confirmDelete(view);

    await expectNotification(view, 'Failed to delete password "Mail"', reload);
    await waitFor(() => expect(passwords.ListFolders).toHaveBeenCalledTimes(2));
    await confirmDelete(view);
    await waitFor(() => expect(passwords.DeletePassword).toHaveBeenCalledTimes(2));
    expect(passwords.DeletePassword.mock.calls).toEqual([
      [mail.id, loadedAt],
      [mail.id, changedAt],
    ]);
  });

  it('shows both paths when a folder rename is refused', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const passwords = installMock();
    const refused = 'entry "mail" exists twice, as "Work/mail" and as "Home/mail"; compare them before you delete either';
    passwords.RenameFolder.mockRejectedValue(refused);
    const view = renderView();
    const dialog = await openFolderMenu(view, 'Rename');
    await fireEvent.input(within(dialog).getByLabelText('New Name'), { target: { value: 'Home' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));

    await expectNotification(view, 'Failed to rename folder "Work"', refused);
    expect(passwords.RenameFolder).toHaveBeenCalledWith('Work', 'Home');
  });

  it('says that deleting a folder deletes its passwords', async () => {
    const passwords = installMock();
    const view = renderView();
    const dialog = await openFolderMenu(view, 'Delete');

    expect(dialog).toHaveTextContent('delete the folder "Work"?');
    expect(dialog).toHaveTextContent('All passwords in this folder and its subfolders will be deleted too.');
    expect(dialog).toHaveTextContent('This action cannot be undone.');
    expect(passwords.DeleteFolder).not.toHaveBeenCalled();
  });

  it('shows why a folder is not deleted', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const passwords = installMock();
    passwords.DeleteFolder.mockRejectedValue('entry is read-only');
    const view = renderView();
    const dialog = await openFolderMenu(view, 'Delete');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));

    await expectNotification(view, 'Failed to delete folder "Work"', 'entry is read-only');
    expect(passwords.DeleteFolder).toHaveBeenCalledWith('Work');
    // A part of the entries may be gone.
    await waitFor(() => expect(passwords.ListPasswords).toHaveBeenCalledTimes(2));
  });

  it('shows what a partial restore could not store and loads the restored entries', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const passwords = installMock();
    const partial = 'staticpw_service: restored 1, could not restore 1: "Work/empty": staticpw: password is empty';
    passwords.RestorePasswords.mockRejectedValue(partial);
    const view = renderView();
    await view.findByText('Mail');
    const dialog = await openRestoreDialog(view, '/tmp/backup.json');
    passwords.ListPasswords.mockResolvedValue([mail, { ...mail, id: 'fedcba9876543210', title: 'Bank' }]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));

    await expectNotification(view, 'Failed to restore passwords', partial);
    expect(await view.findByText('Bank')).toBeInTheDocument();
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(passwords.RestorePasswords).toHaveBeenCalledWith('/tmp/backup.json', false, '', '');
  });

  it('shows that the password of a backup is wrong and keeps the dialog', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const passwords = installMock();
    const wrong = 'staticpw_service: decryption failed (wrong password or corrupt file)';
    passwords.RestorePasswords.mockRejectedValue(wrong);
    const view = renderView();
    const dialog = await openRestoreDialog(view, '/tmp/backup.enc');
    await fireEvent.input(within(dialog).getByLabelText('Password'), { target: { value: 'wrong' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));

    await expectNotification(view, 'Failed to restore passwords', wrong);
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(passwords.RestorePasswords).toHaveBeenCalledWith('/tmp/backup.enc', true, 'aes-256', 'wrong');
  });

  it('closes the dialog and loads the entries after a full restore', async () => {
    const passwords = installMock();
    const view = renderView();
    const dialog = await openRestoreDialog(view, '/tmp/backup.json');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));

    expect(await view.findByText('Imported 2 passwords')).toBeInTheDocument();
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(passwords.ListPasswords).toHaveBeenCalledTimes(2));
  });

  it('closes the dialog and reports an update that is stored', async () => {
    const passwords = installMock();
    const view = renderView();
    const dialog = await openEditDialog(view);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));

    expect(await view.findByRole('alert')).toHaveTextContent('Password "Mail" updated');
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(passwords.UpdatePassword).toHaveBeenCalledTimes(1);
  });
});
