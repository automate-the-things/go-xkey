import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { notificationsState } from '$lib/stores/notifications';
import TrustStore from './TrustStore.svelte';

const FP_A = 'a'.repeat(64);
const FP_B = 'b'.repeat(64);

function cert(fingerprint: string, subject: string, purpose: string) {
  return {
    fingerprint, subject, issuer: subject, algorithm: 'ECDSA',
    not_before: '2025-01-01T00:00:00Z', not_after: '2045-01-01T00:00:00Z',
    is_ca: true, is_expired: false, purpose, source: '', tags: [], system_installed: false,
  };
}

/** Installs a trust service whose list follows SetCertificatePurpose, as the Go one does. */
function installMock(certs = [cert(FP_A, 'CN=Alpha CA', 'general'), cert(FP_B, 'CN=Beta CA', 'user-ca')]) {
  const service = {
    ListCertificates: vi.fn(async () => certs.map((c) => ({ ...c }))),
    CertificateCount: vi.fn(async () => certs.length),
    SetCertificatePurpose: vi.fn(async (fingerprint: string, expected: string, purpose: string) => {
      const target = certs.find((c) => c.fingerprint === fingerprint);
      if (!target) throw new Error('truststore: certificate not found');
      if (target.purpose !== expected) throw new Error('trust: certificate purpose has changed');
      target.purpose = purpose;
    }),
    ExportCertificateDER: vi.fn(),
  };
  (window as any).go = { services: { TrustService: service } };
  return service;
}

const renderView = () => render(TrustStore);
type View = ReturnType<typeof renderView>;

async function rowOf(view: View, subject: string): Promise<HTMLElement> {
  const text = await waitFor(() => view.getByText(subject));
  return text.closest('tr') as HTMLElement;
}

function countOf(view: View, label: string): string {
  const chip = Array.from(view.container.querySelectorAll('.filter-chip'))
    .find((c) => c.textContent?.includes(label));
  return chip?.querySelector('.filter-count')?.textContent?.trim() ?? '';
}

async function choosePurpose(view: View, subject: string, purpose: string): Promise<void> {
  const row = await rowOf(view, subject);
  await fireEvent.click(within(row).getByTestId('truststore-purpose-btn'));
  await fireEvent.change(view.getByLabelText('New purpose'), { target: { value: purpose } });
  await fireEvent.click(view.getByRole('button', { name: 'Change Purpose' }));
}

afterEach(() => {
  cleanup();
  delete (window as any).go;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('TrustStore purpose change', () => {
  it('changes the purpose, and the list and the counts follow', async () => {
    const service = installMock();
    const view = renderView();
    await rowOf(view, 'CN=Alpha CA');
    expect(countOf(view, 'General')).toBe('1');
    expect(countOf(view, 'User CA')).toBe('1');

    await choosePurpose(view, 'CN=Alpha CA', 'user-ca');

    await waitFor(() => expect(countOf(view, 'User CA')).toBe('2'));
    expect(countOf(view, 'General')).toBe('0');
    expect(service.SetCertificatePurpose).toHaveBeenCalledTimes(1);
    expect(service.SetCertificatePurpose).toHaveBeenCalledWith(FP_A, 'general', 'user-ca');
    expect(await rowOf(view, 'CN=Alpha CA')).toHaveTextContent('User CA');

    await fireEvent.click(view.getByRole('button', { name: /^General/ }));
    await waitFor(() => expect(view.queryByText('CN=Alpha CA')).not.toBeInTheDocument());
  });

  it('offers only the purposes with a tab, without synced and the current one', async () => {
    installMock();
    const view = renderView();
    await fireEvent.click(within(await rowOf(view, 'CN=Alpha CA')).getByTestId('truststore-purpose-btn'));

    const select = view.getByLabelText('New purpose') as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).toEqual(
      ['', 'tpm-manufacturer', 'idevid-issuer', 'user-ca', 'bootstrap-ca', 'android-hardware']);
    expect(view.getByRole('button', { name: 'Change Purpose' })).toBeDisabled();
  });

  it('keeps the list when the backend refuses', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const service = installMock();
    service.SetCertificatePurpose.mockRejectedValue(new Error('denied by policy'));
    const view = renderView();

    await choosePurpose(view, 'CN=Alpha CA', 'user-ca');

    await waitFor(() => expect(service.ListCertificates).toHaveBeenCalledTimes(2));
    expect(countOf(view, 'General')).toBe('1');
    expect(countOf(view, 'User CA')).toBe('1');
  });

  it('asks again with the current purpose when it changed since the row was loaded', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const certs = [cert(FP_A, 'CN=Alpha CA', 'general')];
    const service = installMock(certs);
    const view = renderView();
    await rowOf(view, 'CN=Alpha CA');
    certs[0].purpose = 'synced'; // Changed elsewhere; the window still shows General.

    await choosePurpose(view, 'CN=Alpha CA', 'user-ca');

    // The dialog is open again, shows the current purpose and has no choice made.
    await waitFor(() =>
      expect(view.getByText('Current purpose').nextElementSibling).toHaveTextContent('Synced'));
    expect(view.getByRole('button', { name: 'Change Purpose' })).toBeDisabled();
    expect(service.SetCertificatePurpose).toHaveBeenCalledTimes(1);
    expect(certs[0].purpose).toBe('synced');
    expect(countOf(view, 'Synced')).toBe('1');

    // The new choice passes the confirmation that the current purpose asks for.
    await fireEvent.change(view.getByLabelText('New purpose'), { target: { value: 'user-ca' } });
    await fireEvent.click(view.getByRole('button', { name: 'Change Purpose' }));
    await fireEvent.click(await waitFor(() => view.getByRole('button', { name: 'Trust Certificate' })));
    await waitFor(() => expect(countOf(view, 'User CA')).toBe('1'));
    expect(service.SetCertificatePurpose).toHaveBeenLastCalledWith(FP_A, 'synced', 'user-ca');
  });

  it('blocks new edits while a change is saved, and reports the submitted one', async () => {
    notificationsState.set({ items: [] });
    const certs = [cert(FP_A, 'CN=Alpha CA', 'general'), cert(FP_B, 'CN=Beta CA', 'user-ca')];
    const service = installMock(certs);
    let finish = () => {};
    service.SetCertificatePurpose.mockImplementationOnce(() => new Promise<void>((resolve) => {
      finish = () => { certs[0].purpose = 'user-ca'; resolve(); };
    }));
    const view = renderView();
    await choosePurpose(view, 'CN=Alpha CA', 'user-ca');
    expect(service.SetCertificatePurpose).toHaveBeenCalledTimes(1);

    // Every row is blocked, and a click opens no dialog that would be dropped.
    const button = async (subject: string) =>
      within(await rowOf(view, subject)).getByTestId('truststore-purpose-btn');
    expect(await button('CN=Alpha CA')).toBeDisabled();
    expect(await button('CN=Beta CA')).toBeDisabled();
    await fireEvent.click(await button('CN=Beta CA'));
    expect(view.queryByLabelText('New purpose')).not.toBeInTheDocument();
    expect(get(notificationsState).items).toHaveLength(0);

    finish();
    await waitFor(async () => expect(await button('CN=Beta CA')).toBeEnabled());
    expect(get(notificationsState).items.map((n) => n.message))
      .toEqual([`Purpose of certificate ${FP_A.slice(0, 16)} changed to User CA`]);
    expect(countOf(view, 'User CA')).toBe('2');

    // The next change goes through.
    await choosePurpose(view, 'CN=Beta CA', 'general');
    await waitFor(() => expect(countOf(view, 'General')).toBe('1'));
    expect(service.SetCertificatePurpose).toHaveBeenLastCalledWith(FP_B, 'user-ca', 'general');
  });

  it('asks for a confirmation before a certificate leaves synced', async () => {
    const service = installMock([cert(FP_A, 'CN=Alpha CA', 'synced')]);
    const view = renderView();

    // Cancelled: nothing changes.
    await choosePurpose(view, 'CN=Alpha CA', 'bootstrap-ca');
    expect(await waitFor(() => view.getByRole('dialog')))
      .toHaveTextContent(/becomes trusted for the purpose "Bootstrap CA"/);
    await fireEvent.click(view.getByRole('button', { name: 'Cancel' }));
    expect(service.SetCertificatePurpose).not.toHaveBeenCalled();
    expect(countOf(view, 'Synced')).toBe('1');

    // Confirmed: the certificate moves.
    await choosePurpose(view, 'CN=Alpha CA', 'bootstrap-ca');
    expect(service.SetCertificatePurpose).not.toHaveBeenCalled();
    await fireEvent.click(view.getByRole('button', { name: 'Trust Certificate' }));
    await waitFor(() => expect(countOf(view, 'Bootstrap CA')).toBe('1'));
    expect(service.SetCertificatePurpose).toHaveBeenCalledWith(FP_A, 'synced', 'bootstrap-ca');
    expect(countOf(view, 'Synced')).toBe('0');
    expect(view.queryByRole('dialog')).not.toBeInTheDocument();
  });
});

describe('TrustStore DER export', () => {
  it('downloads the exact DER bytes', async () => {
    // Every byte value, so a text decode anywhere on the way would show.
    const der = Uint8Array.from({ length: 256 }, (_, i) => i);
    const service = installMock();
    service.ExportCertificateDER.mockResolvedValue(btoa(String.fromCharCode(...der)));

    let blob: Blob | undefined;
    const revoke = vi.fn();
    vi.stubGlobal('URL', Object.assign(class extends URL {}, {
      createObjectURL: (b: Blob) => { blob = b; return 'blob:der'; },
      revokeObjectURL: revoke,
    }));
    let download = '';
    let revokedAtOnce: boolean | undefined;
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      download = this.download;
      // Runs when the code that called click() has ended, before any timer.
      queueMicrotask(() => { revokedAtOnce = revoke.mock.calls.length > 0; });
    });

    const view = renderView();
    await fireEvent.click(within(await rowOf(view, 'CN=Beta CA')).getByTestId('truststore-export-der-btn'));

    await waitFor(() => expect(download).toBe(`${FP_B}.der`));
    expect(service.ExportCertificateDER).toHaveBeenCalledWith(FP_B);
    const bytes = await new Promise<ArrayBuffer>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result as ArrayBuffer);
      reader.onerror = () => reject(reader.error);
      reader.readAsArrayBuffer(blob as Blob);
    });
    expect(Array.from(new Uint8Array(bytes))).toEqual(Array.from(der));
    // The URL outlives the click, so the browser can start the download.
    expect(revokedAtOnce).toBe(false);
    await waitFor(() => expect(revoke).toHaveBeenCalledWith('blob:der'));
  });

  it('downloads nothing when the export fails', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const service = installMock();
    service.ExportCertificateDER.mockRejectedValue(new Error('truststore: certificate not found'));
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const view = renderView();
    await fireEvent.click(within(await rowOf(view, 'CN=Alpha CA')).getByTestId('truststore-export-der-btn'));

    await waitFor(() => expect(service.ExportCertificateDER).toHaveBeenCalledWith(FP_A));
    expect(click).not.toHaveBeenCalled();
  });
});
