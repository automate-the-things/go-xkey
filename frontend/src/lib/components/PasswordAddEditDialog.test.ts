import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, cleanup } from '@testing-library/svelte';
import PasswordAddEditDialog from './PasswordAddEditDialog.svelte';
import type { StaticPasswordEntry } from '$lib/api/backend';

function entryWithExpiry(expiresAt: string): StaticPasswordEntry {
  return {
    id: 'e1',
    name: 'mail',
    title: 'mail',
    username: 'user',
    password: 'not-a-secret',
    url: '',
    notes: '',
    folder_path: '',
    backend_id: '',
    expires_at: expiresAt,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    is_expired: false,
    days_until_expiry: 30,
    read_only: false,
  };
}

// openDialog shows the dialog with its Advanced section, which has the expiry
// field, open.
async function openDialog(props: { mode: 'add' | 'edit'; entry?: StaticPasswordEntry }) {
  const onSave = vi.fn();
  const view = render(PasswordAddEditDialog, { props: { open: true, onSave, ...props } });
  await fireEvent.click(view.getByRole('button', { name: 'Advanced' }));
  const expiry = view.getByLabelText('Expires At') as HTMLInputElement;
  return { view, onSave, expiry };
}

beforeEach(() => {
  // jsdom has no Web Animations, which the slide of the Advanced section uses.
  (Element.prototype as any).animate = vi.fn(() => ({ cancel: vi.fn(), onfinish: null, currentTime: 0, effect: null }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
  delete (Element.prototype as any).animate;
});

describe('PasswordAddEditDialog expiry', () => {
  it.each([
    { zone: 'Europe/Berlin', when: 'in winter', stored: '2027-01-15T12:00:00Z', shown: '2027-01-15T13:00' },
    { zone: 'Europe/Berlin', when: 'just before summer time', stored: '2027-03-28T00:30:00Z', shown: '2027-03-28T01:30' },
    { zone: 'Europe/Berlin', when: 'just after summer time starts', stored: '2027-03-28T01:30:00Z', shown: '2027-03-28T03:30' },
    { zone: 'America/New_York', when: 'in winter', stored: '2027-01-15T12:00:00Z', shown: '2027-01-15T07:00' },
    { zone: 'America/New_York', when: 'on the previous local day', stored: '2027-07-01T02:00:00Z', shown: '2027-06-30T22:00' },
    { zone: 'America/New_York', when: 'in the repeated hour', stored: '2027-11-07T06:30:00Z', shown: '2027-11-07T01:30' },
    { zone: 'Europe/Berlin', when: 'with seconds and an offset', stored: '2027-01-15T13:00:45+01:00', shown: '2027-01-15T13:00' },
  ])('shows local time and keeps an untouched expiry: $zone $when', async ({ zone, stored, shown }) => {
    vi.stubEnv('TZ', zone);
    const { view, onSave, expiry } = await openDialog({ mode: 'edit', entry: entryWithExpiry(stored) });
    expect(expiry.value).toBe(shown);

    await fireEvent.click(view.getByText('Save'));
    expect(onSave).toHaveBeenCalledTimes(1);
    expect(onSave.mock.calls[0][0].expires_at).toBe(stored);
  });

  it('keeps a stored expiry that it cannot show', async () => {
    const { view, onSave, expiry } = await openDialog({ mode: 'edit', entry: entryWithExpiry('not a date') });
    expect(expiry.value).toBe('');

    await fireEvent.click(view.getByText('Save'));
    expect(onSave.mock.calls[0][0].expires_at).toBe('not a date');
  });

  it('reads a changed expiry as local time', async () => {
    vi.stubEnv('TZ', 'Europe/Berlin');
    const { view, onSave, expiry } = await openDialog({ mode: 'edit', entry: entryWithExpiry('2027-01-15T12:00:00Z') });
    await fireEvent.input(expiry, { target: { value: '2027-07-01T09:15' } });

    await fireEvent.click(view.getByText('Save'));
    expect(onSave.mock.calls[0][0].expires_at).toBe('2027-07-01T07:15:00.000Z');
  });

  it('removes an expiry that the user cleared', async () => {
    const { view, onSave, expiry } = await openDialog({ mode: 'edit', entry: entryWithExpiry('2027-01-15T12:00:00Z') });
    await fireEvent.input(expiry, { target: { value: '' } });

    await fireEvent.click(view.getByText('Save'));
    expect(onSave.mock.calls[0][0].expires_at).toBe('');
  });

  it('leaves an entry without an expiry without one', async () => {
    const { view, onSave } = await openDialog({ mode: 'edit', entry: entryWithExpiry('') });

    await fireEvent.click(view.getByText('Save'));
    expect(onSave.mock.calls[0][0].expires_at).toBe('');
  });

  it('reads the expiry of a new entry as local time', async () => {
    vi.stubEnv('TZ', 'America/New_York');
    const { view, onSave, expiry } = await openDialog({ mode: 'add' });
    await fireEvent.input(view.getByPlaceholderText('e.g. GitHub Account'), { target: { value: 'mail' } });
    await fireEvent.input(view.getByPlaceholderText('Enter or generate'), { target: { value: 'not-a-secret' } });
    await fireEvent.input(expiry, { target: { value: '2027-01-15T07:00' } });

    await fireEvent.click(view.getByRole('button', { name: 'Add' }));
    expect(onSave.mock.calls[0][0].expires_at).toBe('2027-01-15T12:00:00.000Z');
  });
});
