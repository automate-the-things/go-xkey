import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import OATH from './OATH.svelte';
import { oathState, setAccounts } from '$lib/stores/oath';
import { notifications, clearAllNotifications } from '$lib/stores/notifications';
import type { BackendOATHAccount } from '$lib/api/backend';

function backendAccount(id: string, fields: Partial<BackendOATHAccount> = {}): BackendOATHAccount {
  return {
    id, name: id, issuer: id, account_name: `user@${id}`, type: 'totp', algorithm: 'SHA1',
    digits: 6, period: 30, counter: 0, backend_id: 'software', ...fields,
  };
}

function backend(id: string) {
  return { id, type: id, display_name: `Backend ${id}`, enabled: true, connected: true };
}

/** Installs a mock OATHService whose list follows what is added and deleted. */
function installMock(accounts: BackendOATHAccount[] = []) {
  const list = [...accounts];
  const oath = {
    ListAccounts: vi.fn().mockImplementation(() => Promise.resolve([...list])),
    GenerateTOTP: vi.fn().mockImplementation((id: string) =>
      Promise.resolve({ code: '123456', time_left: 30, period: 30, account_id: id })),
    GenerateHOTP: vi.fn().mockImplementation((id: string) =>
      Promise.resolve({ code: '654321', counter: 1, account_id: id })),
    AddAccountManual: vi.fn().mockImplementation(
      (account: string, issuer: string, _secret: string, digits: number, period: number, backend: string) => {
        const added = backendAccount(issuer, { account_name: account, digits, period, backend_id: backend || 'software' });
        list.push(added);
        return Promise.resolve(added);
      }),
    ScanQR: vi.fn().mockResolvedValue({ uri: 'otpauth://totp/Scanned', display_index: 0 }),
    AddScannedAccount: vi.fn().mockImplementation((_uri: string, backend: string) => {
      const added = backendAccount('Scanned', { backend_id: backend || 'software' });
      list.push(added);
      return Promise.resolve(added);
    }),
    DeleteAccount: vi.fn().mockImplementation((id: string) => {
      list.splice(list.findIndex((a) => a.id === id), 1);
      return Promise.resolve(null);
    }),
  };
  (window as any).go = {
    services: {
      OATHService: oath,
      AdminService: { ListBackends: vi.fn().mockResolvedValue([backend('software'), backend('token1')]) },
    },
  };
  return oath;
}

/** Returns the card of the account whose issuer is given. */
async function findCard(issuer: string): Promise<HTMLElement> {
  const card = (await screen.findByText(issuer, { selector: '.totp-issuer' })).closest('.totp-card');
  return card as HTMLElement;
}

/** Fills the add dialog with 8 digits and 60 seconds, and submits it. */
async function addAccount(issuer: string): Promise<void> {
  await fireEvent.click(screen.getAllByRole('button', { name: 'Add Account' })[0]);
  await fireEvent.input(await screen.findByPlaceholderText('e.g., GitHub, Google'), { target: { value: issuer } });
  await fireEvent.input(screen.getByPlaceholderText('e.g., user@example.com'), { target: { value: 'me' } });
  await fireEvent.input(screen.getByPlaceholderText('Base32 encoded secret'), { target: { value: 'JBSWY3DPEHPK3PXP' } });
  await fireEvent.change(screen.getByLabelText('Digits'), { target: { value: '8' } });
  await fireEvent.change(screen.getByLabelText('Period'), { target: { value: '60' } });
  const buttons = screen.getAllByRole('button', { name: 'Add Account' });
  await fireEvent.click(buttons[buttons.length - 1]);
}

function errorMessages(): string[] {
  return get(notifications).filter((n) => n.type === 'error').map((n) => n.message);
}

afterEach(() => {
  cleanup();
  setAccounts([]);
  oathState.update((s) => ({ ...s, searchQuery: '' }));
  clearAllNotifications();
  delete (window as any).go;
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('OATH view: codes', () => {
  /** Renders the view at the start of a 60-second period, on a fake clock. */
  async function renderAtPeriodStart(): Promise<void> {
    vi.useFakeTimers({ now: 1_200_000_000 });
    render(OATH);
    await vi.advanceTimersByTimeAsync(0);
  }

  function timeLeft(card: HTMLElement): string | undefined {
    return card.querySelector('.timer-text')?.textContent?.trim();
  }

  function cardOf(issuer: string): HTMLElement {
    return screen.getByText(issuer, { selector: '.totp-issuer' }).closest('.totp-card') as HTMLElement;
  }

  it('counts down and renews each code on its own period', async () => {
    const oath = installMock([backendAccount('Short'), backendAccount('Long', { period: 60 })]);
    const callsFor = (id: string) => oath.GenerateTOTP.mock.calls.filter((c) => c[0] === id).length;
    await renderAtPeriodStart();
    expect(cardOf('Short')).toHaveTextContent('123 456');
    expect([callsFor('Short'), callsFor('Long')]).toEqual([1, 1]);

    await vi.advanceTimersByTimeAsync(1_000);
    expect([timeLeft(cardOf('Short')), timeLeft(cardOf('Long'))]).toEqual(['29', '59']);

    oath.GenerateTOTP.mockResolvedValue({ code: '777888', time_left: 30, period: 30, account_id: '' });
    await vi.advanceTimersByTimeAsync(30_000);
    expect([callsFor('Short'), callsFor('Long')]).toEqual([2, 1]);
    expect(cardOf('Short')).toHaveTextContent('777 888');
    expect(cardOf('Long')).toHaveTextContent('123 456');

    await vi.advanceTimersByTimeAsync(30_000);
    expect([callsFor('Short'), callsFor('Long')]).toEqual([3, 2]);
    expect(cardOf('Long')).toHaveTextContent('777 888');
  });

  it('shows no code when the renewal failed', async () => {
    const oath = installMock([backendAccount('Short')]);
    await renderAtPeriodStart();
    expect(cardOf('Short')).toHaveTextContent('123 456');

    oath.GenerateTOTP.mockRejectedValue('store closed');
    await vi.advanceTimersByTimeAsync(30_000);
    expect(cardOf('Short')).toHaveTextContent('--- ---');
  });

  it('drops a code that arrives after its period', async () => {
    const oath = installMock([backendAccount('Short')]);
    let finishFirst: (code: unknown) => void = () => {};
    oath.GenerateTOTP.mockImplementationOnce(() => new Promise((resolve) => { finishFirst = resolve; }));
    await renderAtPeriodStart();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(cardOf('Short')).toHaveTextContent('123 456');

    finishFirst({ code: '000111', time_left: 1, period: 30, account_id: 'Short' });
    await vi.advanceTimersByTimeAsync(0);
    expect(cardOf('Short')).toHaveTextContent('123 456');
  });
});

describe('OATH view: HOTP', () => {
  it('makes one code for each click and shows no timer', async () => {
    const oath = installMock([backendAccount('Timed'), backendAccount('Counted', { type: 'hotp', period: 0 })]);
    render(OATH);
    const timed = await findCard('Timed');
    const counted = await findCard('Counted');
    expect(within(timed).queryByRole('button', { name: 'Next code' })).toBeNull();
    expect(timed.querySelector('.totp-timer')).not.toBeNull();
    expect(counted.querySelector('.totp-timer')).toBeNull();
    expect(counted).toHaveTextContent('--- ---');

    await fireEvent.click(within(counted).getByRole('button', { name: 'Next code' }));
    await waitFor(() => expect(counted).toHaveTextContent('654 321'));
    expect(oath.GenerateHOTP.mock.calls).toEqual([['Counted']]);
  });

  it('never raises the counter from the timer', async () => {
    vi.useFakeTimers({ now: 1_200_000_000 });
    const oath = installMock([backendAccount('Counted', { type: 'hotp', period: 30 })]);
    render(OATH);
    await vi.advanceTimersByTimeAsync(61_000);
    expect(screen.getByRole('button', { name: 'Next code' })).toBeInTheDocument();
    expect(oath.GenerateHOTP).not.toHaveBeenCalled();
    expect(oath.GenerateTOTP).not.toHaveBeenCalled();
  });

  it('takes no second click while a code is being made', async () => {
    const oath = installMock([backendAccount('Counted', { type: 'hotp' })]);
    let finish: (code: unknown) => void = () => {};
    oath.GenerateHOTP.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
    render(OATH);
    const button = await screen.findByRole('button', { name: 'Next code' });
    await fireEvent.click(button);
    expect(button).toBeDisabled();
    await fireEvent.click(button);

    finish({ code: '654321', counter: 1, account_id: 'Counted' });
    await waitFor(() => expect(button).toBeEnabled());
    expect(oath.GenerateHOTP).toHaveBeenCalledTimes(1);
  });

  it('shows the error when no code was made', async () => {
    const oath = installMock([backendAccount('Counted', { type: 'hotp' })]);
    oath.GenerateHOTP.mockRejectedValue('counter not saved');
    render(OATH);
    await fireEvent.click(await screen.findByRole('button', { name: 'Next code' }));
    await waitFor(() => expect(errorMessages()).toEqual(['Failed to generate code: counter not saved']));
    expect(await findCard('Counted')).toHaveTextContent('--- ---');
  });
});

describe('OATH view: copy', () => {
  /** Shows one account with the given clipboard, and clicks its copy button. */
  async function copyWith(clipboard: unknown): Promise<void> {
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: clipboard });
    installMock([backendAccount('Okta')]);
    render(OATH);
    const card = await findCard('Okta');
    await waitFor(() => expect(card).toHaveTextContent('123 456'));
    await fireEvent.click(within(card).getByRole('button', { name: 'Copy code' }));
  }

  function shown(): string[][] {
    return get(notifications).map((n) => [n.type, n.message]);
  }

  /** Checks, after the card has the answer, that it confirms no copy. */
  async function expectNoConfirmation(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.getByRole('button', { name: 'Copy code' })).not.toHaveTextContent('Copied');
  }

  afterEach(() => {
    delete (navigator as any).clipboard;
  });

  it('says that the code was copied after the write', async () => {
    let finish: () => void = () => {};
    const writeText = vi.fn().mockImplementation(() => new Promise<void>((resolve) => { finish = resolve; }));
    await copyWith({ writeText });
    expect(writeText.mock.calls).toEqual([['123456']]);
    expect(shown()).toEqual([]);
    await expectNoConfirmation();

    finish();
    await waitFor(() => expect(shown()).toEqual([['success', 'Code copied to clipboard']]));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Copy code' })).toHaveTextContent('Copied'));
  });

  it('copy failure shows an error', async () => {
    await copyWith({ writeText: vi.fn().mockRejectedValue(new Error('denied')) });
    await waitFor(() => expect(shown()).toEqual([['error', 'Failed to copy code']]));
    await expectNoConfirmation();
  });

  it('a missing clipboard shows an error', async () => {
    await copyWith(undefined);
    await waitFor(() => expect(shown()).toEqual([['error', 'Failed to copy code']]));
    await expectNoConfirmation();
  });
});

describe('OATH view: delete', () => {
  /** Clicks the delete button of the card, and then its confirmation. */
  async function deleteCard(issuer: string): Promise<void> {
    const button = within(await findCard(issuer)).getByRole('button', { name: 'Delete account' });
    await fireEvent.click(button);
    await fireEvent.click(button);
  }

  it('keeps the card and shows the error when the delete failed', async () => {
    const oath = installMock([backendAccount('Okta')]);
    oath.DeleteAccount.mockRejectedValue('store is read-only');
    render(OATH);
    await deleteCard('Okta');

    await waitFor(() => expect(errorMessages()).toEqual(['Failed to delete account: store is read-only']));
    expect(await findCard('Okta')).toBeInTheDocument();
    expect(get(notifications).map((n) => n.type)).toEqual(['error']);
  });

  it('removes the card when the account was deleted', async () => {
    const oath = installMock([backendAccount('Okta'), backendAccount('GitHub')]);
    render(OATH);
    await deleteCard('Okta');

    await waitFor(() => expect(screen.queryByText('Okta', { selector: '.totp-issuer' })).toBeNull());
    expect(oath.DeleteAccount.mock.calls).toEqual([['Okta']]);
    expect(await findCard('GitHub')).toBeInTheDocument();
    expect(get(notifications).map((n) => n.message)).toEqual(['Account deleted']);
  });

  it('late older reply does not replace a newer code', async () => {
    // The clock stands still and both accounts have a period of 60 seconds, so
    // both requests are made in the same period.
    vi.useFakeTimers({ now: 1_200_000_000, toFake: ['Date'] });
    const oath = installMock([backendAccount('Okta', { period: 60 })]);
    const replies: ((code: unknown) => void)[] = [];
    oath.GenerateTOTP.mockImplementation(() => new Promise((resolve) => { replies.push(resolve); }));
    render(OATH);
    await deleteCard('Okta');
    await waitFor(() => expect(screen.queryByText('Okta', { selector: '.totp-issuer' })).toBeNull());
    await addAccount('Okta');
    const card = await findCard('Okta');
    await waitFor(() => expect(replies).toHaveLength(2));

    replies[1]({ code: '222222', time_left: 60, period: 60, account_id: 'Okta' });
    await waitFor(() => expect(card).toHaveTextContent('222 222'));
    replies[0]({ code: '111111', time_left: 60, period: 60, account_id: 'Okta' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(card).toHaveTextContent('222 222');
  });
});

describe('OATH view: backend', () => {
  function shownIssuers(): (string | null)[] {
    return [...document.querySelectorAll('.totp-issuer')].map((e) => e.textContent);
  }

  async function chooseBackend(name: string): Promise<void> {
    await fireEvent.click(await screen.findByRole('button', { name }));
  }

  it('shows only the accounts of the chosen backend', async () => {
    installMock([backendAccount('Okta'), backendAccount('GitHub', { backend_id: 'token1' })]);
    render(OATH);
    await findCard('Okta');
    expect(shownIssuers()).toEqual(['Okta', 'GitHub']);

    await chooseBackend('Backend token1');
    expect(shownIssuers()).toEqual(['GitHub']);
    await chooseBackend('All Backends');
    expect(shownIssuers()).toEqual(['Okta', 'GitHub']);
  });

  it('says that the chosen backend has no accounts', async () => {
    installMock([backendAccount('Okta')]);
    render(OATH);
    await findCard('Okta');
    await chooseBackend('Backend token1');
    expect(screen.getByText('No accounts on this backend')).toBeInTheDocument();
  });

  it('stores a typed account in the chosen backend', async () => {
    const oath = installMock();
    render(OATH);
    await chooseBackend('Backend token1');
    await addAccount('Okta');
    await findCard('Okta');
    expect(oath.AddAccountManual.mock.calls[0][5]).toBe('token1');
  });

  it('stores a scanned account in the chosen backend', async () => {
    const oath = installMock();
    render(OATH);
    await chooseBackend('Backend token1');
    await fireEvent.click(screen.getAllByRole('button', { name: 'Add Account' })[0]);
    await fireEvent.click(await screen.findByRole('button', { name: 'Scan QR from Screen' }));
    await findCard('Scanned');
    expect(oath.AddScannedAccount.mock.calls).toEqual([['otpauth://totp/Scanned', 'token1']]);
  });
});

describe('OATH view: add', () => {
  it('stores the digits and the period of the dialog', async () => {
    const oath = installMock();
    render(OATH);
    await addAccount('Okta');

    await waitFor(() => expect(oath.AddAccountManual).toHaveBeenCalledTimes(1));
    expect(oath.AddAccountManual.mock.calls[0]).toEqual(['me', 'Okta', 'JBSWY3DPEHPK3PXP', 8, 60, '']);
    await findCard('Okta');
    expect(get(oathState).accounts[0]).toMatchObject({ digits: 8, period: 60 });
  });

  it('shows the error when the account was not stored', async () => {
    const oath = installMock();
    oath.AddAccountManual.mockRejectedValue('credential exists');
    render(OATH);
    await addAccount('Okta');

    await waitFor(() => expect(errorMessages()).toEqual(['Failed to add account: credential exists']));
    expect(get(oathState).accounts).toEqual([]);
  });
});
