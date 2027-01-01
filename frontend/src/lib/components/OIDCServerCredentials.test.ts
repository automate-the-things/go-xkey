import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { connectionState } from '$lib/stores/connection';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import OIDCServerCredentials from './OIDCServerCredentials.svelte';

/**
 * OIDCServerCredentials drives OIDCServerService through window.go -- the
 * seam the Wails runtime uses -- so these tests exercise the calls a desktop
 * build makes.
 */

const active = {
  scope: 'tenant', name: 'codex', template: 'openai', status: 'active', refreshable: true,
  expires_at: '2026-10-01T12:00:00Z', supports_device: true,
};
const relogin = {
  scope: 'user', owner: 'alice', name: 'mine', template: 'openai', status: 'relogin_required',
  status_reason: 'refresh token revoked', refreshable: true, supports_device: true,
};
const claude = {
  scope: 'tenant', name: 'claude', template: 'anthropic', status: 'expired', refreshable: false, supports_device: false,
};
const templates = [
  { name: 'anthropic', description: 'Claude token', requires_issuer: false, supports_device: false, supports_import: true, no_refresh: true },
  { name: 'okta', description: 'Okta', requires_issuer: true, supports_device: false, supports_import: false, no_refresh: false },
  { name: 'openai', description: 'ChatGPT', issuer: 'https://auth.openai.com', requires_issuer: false, supports_device: true, supports_import: true, no_refresh: false },
];

function installMock(connected = true, credentials: unknown[] = [active, relogin, claude]) {
  const svc = {
    Connected: vi.fn().mockResolvedValue(connected),
    ServerTemplates: vi.fn().mockResolvedValue(templates),
    ListServerCredentials: vi.fn().mockResolvedValue(credentials),
    CreateServerCredential: vi.fn().mockResolvedValue({ ...active, name: 'new', status: 'pending' }),
    ImportServerTokens: vi.fn().mockResolvedValue({ ...claude, status: 'active' }),
    ImportCodexAuth: vi.fn().mockResolvedValue(active),
    StartServerDeviceLogin: vi.fn().mockResolvedValue({
      ...active, status: 'pending',
      device_login: {
        user_code: 'ABCD-1234', verification_uri: 'https://auth.example.com/device',
        interval_seconds: 5, expires_at: '2099-01-01T00:00:00Z',
      },
    }),
    PollServerDeviceLogin: vi.fn().mockResolvedValue({ ...active }),
    RefreshServerCredential: vi.fn().mockResolvedValue(active),
    DeleteServerCredential: vi.fn().mockResolvedValue(undefined),
    CopyServerAccessToken: vi.fn().mockResolvedValue(undefined),
  };
  (window as any).go = { services: { OIDCServerService: svc } };
  return svc;
}

interface Deferred {
  promise: Promise<unknown>;
  resolve: (value: unknown) => void;
  reject: (reason: unknown) => void;
}

/** A backend answer that the test gives when it is ready. */
function deferred(): Deferred {
  let resolve: Deferred['resolve'] = () => {};
  let reject: Deferred['reject'] = () => {};
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function type(id: string, value: string) {
  await fireEvent.input(document.getElementById(id) as HTMLInputElement, { target: { value } });
}

async function renderLoaded() {
  const svc = installMock();
  const view = render(OIDCServerCredentials);
  await waitFor(() => expect(view.getByTestId('server-cred-codex')).toBeInTheDocument());
  return { svc, view };
}

const codexRef = { tenant_id: '', scope: 'tenant', owner: '', name: 'codex' };

/** The answer to a device login start that waits for the user. */
function pendingLogin(userCode: string) {
  return {
    ...active, status: 'pending',
    device_login: {
      user_code: userCode, verification_uri: 'https://auth.example.com/device',
      interval_seconds: 5, expires_at: '2099-01-01T00:00:00Z',
    },
  };
}

function rowButton(view: { getByTestId: (id: string) => HTMLElement }, credential: string, label: string): HTMLButtonElement {
  const row = within(view.getByTestId(`server-cred-${credential}`));
  return row.getByText(label).closest('button') as HTMLButtonElement;
}

function errorMessages(): string[] {
  return get(notifications).filter((n) => n.type === 'error').map((n) => n.message);
}

/** Lets the component handle an answer that must change nothing. */
async function settle() {
  await new Promise((resolve) => setTimeout(resolve, 0));
  await tick();
}

afterEach(() => {
  cleanup();
  clearAllNotifications();
  connectionState.update((state) => ({ ...state, state: 'disconnected' }));
  delete (window as any).go;
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('OIDCServerCredentials', () => {
  it('renders nothing and lists nothing when no server is connected', async () => {
    const svc = installMock(false);
    const view = render(OIDCServerCredentials);
    await waitFor(() => expect(svc.Connected).toHaveBeenCalled());
    expect(view.queryByTestId('oidc-server-credentials')).toBeNull();
    expect(svc.ListServerCredentials).not.toHaveBeenCalled();
  });

  it('lists the server credentials with status badges, flagging those needing attention', async () => {
    const { svc, view } = await renderLoaded();
    expect(svc.ListServerCredentials).toHaveBeenCalledWith('');

    const codex = view.getByTestId('server-cred-codex');
    expect(within(codex).getByText('Active')).toBeInTheDocument();
    expect(within(codex).getByText('Shared')).toBeInTheDocument();
    expect(codex).not.toHaveClass('attention');

    const mine = view.getByTestId('server-cred-mine');
    expect(within(mine).getByText('Re-login required')).toBeInTheDocument();
    expect(within(mine).getByText('refresh token revoked')).toBeInTheDocument();
    expect(within(mine).getByText('Personal (alice)')).toBeInTheDocument();
    expect(mine).toHaveClass('attention');
    expect(within(mine).queryByText('Copy token')).toBeNull();

    const claudeRow = view.getByTestId('server-cred-claude');
    expect(within(claudeRow).getByText('Expired')).toBeInTheDocument();
    expect(claudeRow).toHaveClass('attention');
    expect(within(claudeRow).queryByText('Device login')).toBeNull();
    expect(within(claudeRow).queryByText('Refresh')).toBeNull();
  });

  it('shows a listing error', async () => {
    const svc = installMock();
    svc.ListServerCredentials.mockRejectedValue(new Error('permission denied'));
    const view = render(OIDCServerCredentials);
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('permission denied'));
  });

  it('creates a credential from a template and scope', async () => {
    const { svc, view } = await renderLoaded();
    await fireEvent.click(view.getByText('Add server credential'));
    await type('server-cred-name', ' codex2 ');
    await fireEvent.change(document.getElementById('server-cred-scope') as HTMLSelectElement, { target: { value: 'tenant' } });
    await fireEvent.click(view.getByText('Create'));
    await waitFor(() => expect(svc.CreateServerCredential).toHaveBeenCalledWith(
      { scope: 'tenant', name: 'codex2' },
      { template: 'openai', issuer: '', client_id: '', scopes: [], device_authorization_endpoint: '' },
    ));
  });

  it('refuses a create without a name or a required issuer', async () => {
    const { svc, view } = await renderLoaded();
    await fireEvent.click(view.getByText('Add server credential'));
    await fireEvent.click(view.getByText('Create'));
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('A credential name is required.'));

    await type('server-cred-name', 'corp');
    await fireEvent.change(document.getElementById('server-cred-template') as HTMLSelectElement, { target: { value: 'okta' } });
    await fireEvent.click(view.getByText('Create'));
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('needs an issuer URL'));
    expect(svc.CreateServerCredential).not.toHaveBeenCalled();
  });

  it('shows a refused create in its dialog', async () => {
    const { svc, view } = await renderLoaded();
    svc.CreateServerCredential.mockRejectedValue(new Error('oidc credential exists'));
    await fireEvent.click(view.getByText('Add server credential'));
    await type('server-cred-name', 'codex');
    await fireEvent.click(view.getByText('Create'));
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('oidc credential exists'));
  });

  it('imports tokens and clears them after submit', async () => {
    const { svc, view } = await renderLoaded();
    await fireEvent.click(view.getByText('Import login'));
    await type('server-import-name', 'claude');
    await type('server-import-access', 'sk-ant-secret');
    const buttons = view.getAllByText('Import');
    await fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(svc.ImportServerTokens).toHaveBeenCalledWith(
      { scope: 'user', name: 'claude' },
      { access_token: 'sk-ant-secret', refresh_token: '', expires_at: '' },
      'anthropic', true,
    ));
    expect(view.queryByDisplayValue('sk-ant-secret')).toBeNull();
  });

  it('imports a pasted codex auth.json and clears it even when refused', async () => {
    const { svc, view } = await renderLoaded();
    svc.ImportCodexAuth.mockRejectedValue(new Error('oidc: invalid codex auth.json'));
    await fireEvent.click(within(view.getByTestId('server-cred-codex')).getByText('Import'));
    expect(view.getByRole('tab', { name: 'codex auth.json' })).toHaveAttribute('aria-selected', 'true');
    const area = document.getElementById('server-import-codex') as HTMLTextAreaElement;
    await fireEvent.input(area, { target: { value: '{"tokens":{}}' } });
    const buttons = view.getAllByText('Import');
    await fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(svc.ImportCodexAuth).toHaveBeenCalledWith(
      { scope: 'tenant', name: 'codex' }, '{"tokens":{}}', false,
    ));
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('invalid codex auth.json'));
    expect((document.getElementById('server-import-codex') as HTMLTextAreaElement).value).toBe('');
  });

  it('refuses an import without an access token', async () => {
    const { svc, view } = await renderLoaded();
    await fireEvent.click(view.getByText('Import login'));
    await type('server-import-name', 'claude');
    const buttons = view.getAllByText('Import');
    await fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('An access token is required.'));
    expect(svc.ImportServerTokens).not.toHaveBeenCalled();
  });

  it('runs a device login: shows the code and polls at the interval until active', async () => {
    const { svc, view } = await renderLoaded();
    vi.useFakeTimers();
    svc.PollServerDeviceLogin
      .mockResolvedValueOnce({ ...active, status: 'pending', device_login: { user_code: 'ABCD-1234', verification_uri: 'https://auth.example.com/device', interval_seconds: 10, expires_at: '2099-01-01T00:00:00Z' } })
      .mockResolvedValueOnce({ ...active });
    await fireEvent.click(within(view.getByTestId('server-cred-codex')).getByText('Device login'));
    await vi.advanceTimersByTimeAsync(0);
    await tick();
    expect(svc.StartServerDeviceLogin).toHaveBeenCalledWith(codexRef);
    expect(view.getByTestId('device-user-code')).toHaveTextContent('ABCD-1234');
    expect(view.getByText('https://auth.example.com/device')).toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(4900);
    expect(svc.PollServerDeviceLogin).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(100);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(9900);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(100);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(2);
    await tick();
    expect(view.queryByTestId('device-login')).toBeNull();
  });

  it('stops polling when the device dialog is closed', async () => {
    const { svc, view } = await renderLoaded();
    vi.useFakeTimers();
    svc.PollServerDeviceLogin.mockResolvedValue({ ...active, status: 'pending' });
    await fireEvent.click(within(view.getByTestId('server-cred-codex')).getByText('Device login'));
    await vi.advanceTimersByTimeAsync(0);
    await tick();
    await fireEvent.click(view.getByText('Close'));
    await vi.advanceTimersByTimeAsync(60_000);
    expect(svc.PollServerDeviceLogin).not.toHaveBeenCalled();
  });

  it.each([
    ['success', (poll: Deferred) => poll.resolve({ ...active })],
    ['pending', (poll: Deferred) => poll.resolve({ ...active, status: 'pending', device_login: { user_code: 'OLD-CODE', verification_uri: 'https://old.example.com/device', interval_seconds: 1, expires_at: '2099-01-01T00:00:00Z' } })],
    ['failure', (poll: Deferred) => poll.reject('old login failed')],
  ])('an old poll does not touch a new login (%s)', async (_name, answer) => {
    const { svc, view } = await renderLoaded();
    vi.useFakeTimers();
    const poll = deferred();
    svc.PollServerDeviceLogin
      .mockReturnValueOnce(poll.promise)
      .mockResolvedValue({ ...active, status: 'pending' });
    const login = within(view.getByTestId('server-cred-codex')).getByText('Device login');
    await fireEvent.click(login);
    await vi.advanceTimersByTimeAsync(5000);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(1);
    await fireEvent.click(view.getByText('Close'));
    await fireEvent.click(login);
    await vi.advanceTimersByTimeAsync(0);
    expect(svc.StartServerDeviceLogin).toHaveBeenCalledTimes(2);

    answer(poll);
    await vi.advanceTimersByTimeAsync(4900);
    await tick();
    expect(view.getByTestId('device-user-code')).toHaveTextContent('ABCD-1234');
    expect(view.getByTestId('device-status')).toHaveTextContent('pending');
    // The new login still polls, once, at its own interval.
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(100);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(2);
  });

  it('does not poll when it is left while a device login starts', async () => {
    const { svc, view } = await renderLoaded();
    vi.useFakeTimers();
    const start = deferred();
    svc.StartServerDeviceLogin.mockReturnValue(start.promise);
    await fireEvent.click(within(view.getByTestId('server-cred-codex')).getByText('Device login'));
    view.unmount();
    start.resolve({
      ...active, status: 'pending',
      device_login: { user_code: 'ABCD-1234', verification_uri: 'https://auth.example.com/device', interval_seconds: 5, expires_at: '2099-01-01T00:00:00Z' },
    });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(svc.PollServerDeviceLogin).not.toHaveBeenCalled();
  });

  describe('overlapping device logins', () => {
    const answers: [string, (start: Deferred) => void][] = [
      ['success', (start) => start.resolve(pendingLogin('OLD-CODE'))],
      ['error', (start) => start.reject('old start failed')],
    ];

    it.each(answers)('a late start of another credential changes nothing (%s)', async (_name, answer) => {
      const { svc, view } = await renderLoaded();
      const older = deferred();
      const newer = deferred();
      svc.StartServerDeviceLogin.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise);
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));
      await fireEvent.click(rowButton(view, 'mine', 'Device login'));
      expect(svc.StartServerDeviceLogin).toHaveBeenCalledTimes(2);

      answer(older);
      await settle();
      expect(rowButton(view, 'mine', 'Device login')).toBeDisabled();
      expect(view.queryByTestId('device-login')).toBeNull();
      expect(errorMessages()).toEqual([]);

      newer.resolve(pendingLogin('NEW-CODE'));
      await waitFor(() => expect(view.getByTestId('device-user-code')).toHaveTextContent('NEW-CODE'));
      expect(rowButton(view, 'mine', 'Device login')).toBeEnabled();
    });

    it.each(answers)('a late start changes nothing after the newer login is shown (%s)', async (_name, answer) => {
      const { svc, view } = await renderLoaded();
      const older = deferred();
      svc.StartServerDeviceLogin
        .mockReturnValueOnce(older.promise)
        .mockResolvedValueOnce(pendingLogin('NEW-CODE'));
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));
      await fireEvent.click(rowButton(view, 'mine', 'Device login'));
      await waitFor(() => expect(view.getByTestId('device-user-code')).toHaveTextContent('NEW-CODE'));

      answer(older);
      await settle();
      expect(view.getByTestId('device-user-code')).toHaveTextContent('NEW-CODE');
      expect(errorMessages()).toEqual([]);
    });

    it.each(answers)('a late start of the same credential changes nothing (%s)', async (_name, answer) => {
      const { svc, view } = await renderLoaded();
      const older = deferred();
      const newer = deferred();
      svc.StartServerDeviceLogin.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise);
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));
      // A finished refresh enables the button of the credential again.
      await fireEvent.click(rowButton(view, 'codex', 'Refresh'));
      await waitFor(() => expect(svc.ListServerCredentials).toHaveBeenCalledTimes(2));
      await waitFor(() => expect(rowButton(view, 'codex', 'Device login')).toBeEnabled());
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));
      expect(svc.StartServerDeviceLogin).toHaveBeenCalledTimes(2);

      answer(older);
      await settle();
      expect(rowButton(view, 'codex', 'Device login')).toBeDisabled();
      expect(view.queryByTestId('device-login')).toBeNull();
      expect(errorMessages()).toEqual([]);

      newer.resolve(pendingLogin('NEW-CODE'));
      await waitFor(() => expect(view.getByTestId('device-user-code')).toHaveTextContent('NEW-CODE'));
      expect(rowButton(view, 'codex', 'Device login')).toBeEnabled();
    });

    it('a start does not enable the button of a running refresh', async () => {
      const { svc, view } = await renderLoaded();
      const start = deferred();
      const refresh = deferred();
      svc.StartServerDeviceLogin.mockReturnValueOnce(start.promise);
      svc.RefreshServerCredential.mockReturnValueOnce(refresh.promise);
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));
      await fireEvent.click(rowButton(view, 'mine', 'Refresh'));

      start.resolve(pendingLogin('ABCD-1234'));
      await waitFor(() => expect(view.getByTestId('device-user-code')).toHaveTextContent('ABCD-1234'));
      expect(rowButton(view, 'mine', 'Refresh')).toBeDisabled();
    });

    it.each(answers)('a start that was left at a disconnect enables its button again (%s)', async (_name, answer) => {
      connectionState.update((state) => ({ ...state, state: 'connected' }));
      const { svc, view } = await renderLoaded();
      const start = deferred();
      svc.StartServerDeviceLogin.mockReturnValueOnce(start.promise);
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));

      svc.Connected.mockResolvedValue(false);
      connectionState.update((state) => ({ ...state, state: 'disconnected' }));
      await waitFor(() => expect(view.queryByTestId('server-cred-codex')).toBeNull());
      svc.Connected.mockResolvedValue(true);
      connectionState.update((state) => ({ ...state, state: 'connected' }));
      await waitFor(() => expect(view.getByTestId('server-cred-codex')).toBeInTheDocument());
      expect(rowButton(view, 'codex', 'Device login')).toBeDisabled();

      answer(start);
      await waitFor(() => expect(rowButton(view, 'codex', 'Device login')).toBeEnabled());
      expect(view.queryByTestId('device-login')).toBeNull();
      expect(errorMessages()).toEqual([]);
    });

    it.each([
      ['refused', (start: Deferred) => start.reject('start failed'), 'start failed'],
      ['without a device login', (start: Deferred) => start.resolve({ ...active }), 'The server started no device login'],
    ])('the current start reports its error (%s)', async (_name, answer, message) => {
      const { svc, view } = await renderLoaded();
      const start = deferred();
      svc.StartServerDeviceLogin.mockReturnValueOnce(start.promise);
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));
      answer(start);
      await waitFor(() => expect(errorMessages()).toEqual([message]));
      expect(rowButton(view, 'codex', 'Device login')).toBeEnabled();
    });
  });

  describe('the owner of the busy state', () => {
    type View = {
      getByTestId: (id: string) => HTMLElement;
      getByText: (text: string) => HTMLElement;
      getByRole: (role: string) => HTMLElement;
    };
    type Method = 'RefreshServerCredential' | 'CopyServerAccessToken' | 'CreateServerCredential'
      | 'ImportServerTokens' | 'DeleteServerCredential';
    type Action = { name: string; method: Method; open: (view: View) => Promise<void>; button: (view: View) => HTMLButtonElement };

    /** The submit button of the open dialog, never a button of the page with the same label. */
    function submitButton(view: View, label: string): HTMLButtonElement {
      return within(view.getByRole('dialog')).getByText(label).closest('button') as HTMLButtonElement;
    }

    const rowActions: Action[] = [
      { name: 'refresh', method: 'RefreshServerCredential', open: async () => {}, button: (view) => rowButton(view, 'codex', 'Refresh') },
      { name: 'copy', method: 'CopyServerAccessToken', open: async () => {}, button: (view) => rowButton(view, 'codex', 'Copy token') },
    ];
    const dialogActions: Action[] = [
      {
        name: 'create', method: 'CreateServerCredential', button: (view) => submitButton(view, 'Create'),
        open: async (view) => {
          await fireEvent.click(view.getByText('Add server credential'));
          await type('server-cred-name', 'new');
        },
      },
      {
        name: 'import', method: 'ImportServerTokens', button: (view) => submitButton(view, 'Import'),
        open: async (view) => {
          await fireEvent.click(view.getByText('Import login'));
          await type('server-import-name', 'claude');
          await type('server-import-access', 'token');
        },
      },
      {
        name: 'delete', method: 'DeleteServerCredential', button: (view) => submitButton(view, 'Delete'),
        open: async (view) => {
          await fireEvent.click(rowButton(view, 'codex', 'Delete'));
        },
      },
    ];
    const answers: { result: string; answer: (call: Deferred) => void; errors: string[]; closesDialog: boolean }[] = [
      { result: 'success', answer: (call) => call.resolve({ ...active }), errors: [], closesDialog: true },
      { result: 'error', answer: (call) => call.reject('refused'), errors: ['refused'], closesDialog: false },
    ];
    const withAnswers = (actions: Action[]) => actions.flatMap((action) => answers.map((a) => ({ ...action, ...a })));

    it.each(withAnswers(rowActions))('a late $name leaves a device login busy ($result)', async ({ method, button, answer, errors }) => {
      const { svc, view } = await renderLoaded();
      const late = deferred();
      const start = deferred();
      svc[method].mockReturnValueOnce(late.promise);
      svc.StartServerDeviceLogin.mockReturnValueOnce(start.promise);
      await fireEvent.click(button(view));
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));

      answer(late);
      await settle();
      await waitFor(() => expect(rowButton(view, 'codex', 'Device login')).toBeDisabled());
      expect(errorMessages()).toEqual(errors);

      start.resolve(pendingLogin('NEW-CODE'));
      await waitFor(() => expect(rowButton(view, 'codex', 'Device login')).toBeEnabled());
      expect(view.getByTestId('device-user-code')).toHaveTextContent('NEW-CODE');
    });

    it.each(withAnswers(dialogActions))('a late $name of a closed dialog leaves a device login busy ($result)', async ({ method, open, button, answer }) => {
      const { svc, view } = await renderLoaded();
      const late = deferred();
      svc[method].mockReturnValueOnce(late.promise);
      svc.StartServerDeviceLogin.mockReturnValueOnce(deferred().promise);
      await open(view);
      await fireEvent.click(button(view));
      expect(svc[method]).toHaveBeenCalledTimes(1);
      await fireEvent.click(view.getByLabelText('Close dialog'));
      await fireEvent.click(rowButton(view, 'codex', 'Device login'));

      answer(late);
      await settle();
      await waitFor(() => expect(rowButton(view, 'codex', 'Device login')).toBeDisabled());
    });

    it.each(answers)('a late refresh leaves a newer refresh of the same credential busy ($result)', async ({ answer }) => {
      const { svc, view } = await renderLoaded();
      const older = deferred();
      const newer = deferred();
      svc.RefreshServerCredential.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise);
      await fireEvent.click(rowButton(view, 'codex', 'Refresh'));
      // Another action takes the busy state, so the button is enabled again.
      await fireEvent.click(rowButton(view, 'codex', 'Copy token'));
      await fireEvent.click(rowButton(view, 'codex', 'Refresh'));
      expect(svc.RefreshServerCredential).toHaveBeenCalledTimes(2);

      answer(older);
      await settle();
      await waitFor(() => expect(rowButton(view, 'codex', 'Refresh')).toBeDisabled());

      newer.resolve({ ...active });
      await waitFor(() => expect(rowButton(view, 'codex', 'Refresh')).toBeEnabled());
    });

    it.each(withAnswers([...rowActions, ...dialogActions]))('a $name that ends alone clears its own state ($result)', async ({ method, open, button, answer, closesDialog }) => {
      const { svc, view } = await renderLoaded();
      const call = deferred();
      svc[method].mockReturnValueOnce(call.promise);
      await open(view);
      await fireEvent.click(button(view));
      expect(svc[method]).toHaveBeenCalledTimes(1);
      expect(button(view)).toBeDisabled();

      answer(call);
      await settle();
      await waitFor(() => expect(view.getByTestId('server-cred-codex')).toBeInTheDocument());
      // A success closes the dialog: open it again to see its button. After an
      // error the dialog is still open, with the button that was busy.
      if (closesDialog) {
        await open(view);
      }
      await waitFor(() => expect(button(view)).toBeEnabled());
    });
  });

  describe('a late answer to a dialog', () => {
    type View = {
      getByTestId: (id: string) => HTMLElement;
      getByText: (text: string) => HTMLElement;
      getByRole: (role: string) => HTMLElement;
      getByLabelText: (text: string) => HTMLElement;
    };
    type Dialog = {
      name: string;
      method: 'CreateServerCredential' | 'ImportServerTokens' | 'DeleteServerCredential';
      submit: string;
      open: (view: View, credential: string) => Promise<void>;
      expectContent: (view: View, credential: string) => void;
    };

    function dialogButton(view: View, label: string): HTMLButtonElement {
      return within(view.getByRole('dialog')).getByText(label).closest('button') as HTMLButtonElement;
    }

    function successCount(): number {
      return get(notifications).filter((n) => n.type === 'success').length;
    }

    const createDialog: Dialog = {
      name: 'create', method: 'CreateServerCredential', submit: 'Create',
      open: async (view, credential) => {
        await fireEvent.click(view.getByText('Add server credential'));
        await type('server-cred-name', credential);
      },
      expectContent: (_view, credential) => {
        expect(document.getElementById('server-cred-name')).toHaveValue(credential);
      },
    };
    const importDialog: Dialog = {
      name: 'import', method: 'ImportServerTokens', submit: 'Import',
      open: async (view, credential) => {
        await fireEvent.click(view.getByText('Import login'));
        await type('server-import-name', credential);
        await type('server-import-access', `token-${credential}`);
      },
      expectContent: (_view, credential) => {
        expect(document.getElementById('server-import-name')).toHaveValue(credential);
        expect(document.getElementById('server-import-access')).toHaveValue(`token-${credential}`);
      },
    };
    const deleteDialog: Dialog = {
      name: 'delete', method: 'DeleteServerCredential', submit: 'Delete',
      open: async (view, credential) => {
        await fireEvent.click(rowButton(view, credential, 'Delete'));
      },
      expectContent: (view, credential) => {
        expect(view.getByRole('dialog')).toHaveTextContent(`Delete "${credential}" from the server?`);
      },
    };
    const dialogs = [createDialog, importDialog, deleteDialog];
    const closings: { way: string; close: (view: View) => Promise<void> }[] = [
      { way: 'Cancel', close: async (view) => { await fireEvent.click(dialogButton(view, 'Cancel')); } },
      { way: 'Escape', close: async () => { await fireEvent.keyDown(window, { key: 'Escape' }); } },
      { way: 'the close button', close: async (view) => { await fireEvent.click(view.getByLabelText('Close dialog')); } },
    ];
    const closedDialogs = dialogs.flatMap((dialog) => closings.map((closing) => ({ ...dialog, ...closing })));

    /** Opens the dialog for codex and submits it; the test gives the answer. */
    async function submitted(dialog: Dialog) {
      const { svc, view } = await renderLoaded();
      const call = deferred();
      svc[dialog.method].mockReturnValueOnce(call.promise);
      await dialog.open(view, 'codex');
      await fireEvent.click(dialogButton(view, dialog.submit));
      expect(svc[dialog.method]).toHaveBeenCalledTimes(1);
      return { svc, view, call };
    }

    it.each(closedDialogs)('a late $name success keeps the dialog opened after $way', async (dialog) => {
      const { svc, view, call } = await submitted(dialog);
      await dialog.close(view);
      expect(view.queryByRole('dialog')).toBeNull();
      await dialog.open(view, 'claude');

      call.resolve({ ...active });
      await waitFor(() => expect(svc.ListServerCredentials).toHaveBeenCalledTimes(2));
      await settle();
      expect(successCount()).toBe(1);
      dialog.expectContent(view, 'claude');
    });

    it.each(closedDialogs)('a late $name error stays out of the dialog opened after $way', async (dialog) => {
      const { view, call } = await submitted(dialog);
      await dialog.close(view);
      expect(view.queryByRole('dialog')).toBeNull();
      await dialog.open(view, 'claude');

      call.reject('refused');
      await waitFor(() => expect(errorMessages()).toEqual(['refused']));
      await settle();
      expect(view.queryByRole('alert')).toBeNull();
      dialog.expectContent(view, 'claude');
    });

    it.each(dialogs)('a late $name error of a closed dialog is a notification', async (dialog) => {
      const { view, call } = await submitted(dialog);
      await fireEvent.click(dialogButton(view, 'Cancel'));

      call.reject('refused');
      await waitFor(() => expect(errorMessages()).toEqual(['refused']));
      expect(view.queryByRole('dialog')).toBeNull();
    });

    it.each(dialogs)('a late $name error after the page is left is a notification', async (dialog) => {
      const { view, call } = await submitted(dialog);
      view.unmount();

      call.reject('refused');
      await waitFor(() => expect(errorMessages()).toEqual(['refused']));
    });

    it.each(dialogs)('a $name success closes the dialog that is still open', async (dialog) => {
      const { svc, view, call } = await submitted(dialog);

      call.resolve({ ...active });
      await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
      await waitFor(() => expect(svc.ListServerCredentials).toHaveBeenCalledTimes(2));
      expect(successCount()).toBe(1);
    });

    it.each([createDialog, importDialog])('a $name error shows in the dialog that is still open', async (dialog) => {
      const { view, call } = await submitted(dialog);

      call.reject('refused');
      await waitFor(() => expect(within(view.getByRole('dialog')).getByRole('alert')).toHaveTextContent('refused'));
      expect(errorMessages()).toEqual([]);
    });
  });

  it('does not poll again when it is left during a poll', async () => {
    const { svc, view } = await renderLoaded();
    vi.useFakeTimers();
    const poll = deferred();
    svc.PollServerDeviceLogin.mockReturnValue(poll.promise);
    await fireEvent.click(within(view.getByTestId('server-cred-codex')).getByText('Device login'));
    await vi.advanceTimersByTimeAsync(5000);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(1);
    view.unmount();
    poll.resolve({ ...active, status: 'pending' });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(1);
  });

  it('reports an expired device login and stops polling', async () => {
    const { svc, view } = await renderLoaded();
    vi.useFakeTimers();
    svc.PollServerDeviceLogin.mockResolvedValue({ ...active, status: 'expired' });
    await fireEvent.click(within(view.getByTestId('server-cred-codex')).getByText('Device login'));
    await vi.advanceTimersByTimeAsync(5000);
    await tick();
    expect(view.getByRole('alert')).toHaveTextContent('not approved in time');
    await vi.advanceTimersByTimeAsync(60_000);
    expect(svc.PollServerDeviceLogin).toHaveBeenCalledTimes(1);
  });

  it('refreshes, copies the token on click only, and deletes', async () => {
    const { svc, view } = await renderLoaded();
    expect(svc.CopyServerAccessToken).not.toHaveBeenCalled();
    const row = view.getByTestId('server-cred-codex');

    await fireEvent.click(within(row).getByText('Refresh'));
    await waitFor(() => expect(svc.RefreshServerCredential).toHaveBeenCalledWith(codexRef));

    await fireEvent.click(within(row).getByText('Copy token'));
    await waitFor(() => expect(svc.CopyServerAccessToken).toHaveBeenCalledWith(codexRef));

    await fireEvent.click(within(row).getByText('Delete'));
    const buttons = view.getAllByText('Delete');
    await fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(svc.DeleteServerCredential).toHaveBeenCalledWith(codexRef));
  });

  it('keeps the list when a refresh or delete is refused', async () => {
    const { svc, view } = await renderLoaded();
    svc.RefreshServerCredential.mockRejectedValue(new Error('relogin required'));
    svc.DeleteServerCredential.mockRejectedValue(new Error('permission denied'));
    const row = view.getByTestId('server-cred-codex');
    await fireEvent.click(within(row).getByText('Refresh'));
    await waitFor(() => expect(svc.RefreshServerCredential).toHaveBeenCalled());
    await fireEvent.click(within(row).getByText('Delete'));
    const buttons = view.getAllByText('Delete');
    await fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(svc.DeleteServerCredential).toHaveBeenCalled());
    expect(svc.ListServerCredentials).toHaveBeenCalledTimes(1);
    expect(view.getByTestId('server-cred-codex')).toBeInTheDocument();
  });
});
