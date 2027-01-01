import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, cleanup, waitFor } from '@testing-library/svelte';
import Certificates from './Certificates.svelte';

/**
 * ListAllCertificates keeps one record per backend, so the same
 * certificate held by two backends arrives twice with one fingerprint.
 * The All view lists both rows.
 */

const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';

function cert(backend: string) {
  return {
    backend,
    key_id: 'signing-key',
    subject: 'CN=shared.example',
    issuer: 'CN=Example CA',
    not_before: '2026-01-01T00:00:00Z',
    not_after: '2027-01-01T00:00:00Z',
    algorithm: 'ECDSA P-256',
    is_ca: false,
    is_expired: false,
    fingerprint: 'AA:BB:CC',
    pem,
  };
}

afterEach(() => {
  cleanup();
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('Certificates view', () => {
  it('lists the same certificate once per backend that holds it', async () => {
    (window as any).go = {
      services: {
        CertificateService: {
          ListAllCertificates: vi.fn().mockResolvedValue([cert('software'), cert('pkcs11')]),
        },
        AdminService: { ListBackends: vi.fn().mockResolvedValue([]) },
      },
    };

    const view = render(Certificates);

    await waitFor(() => expect(view.getAllByText('CN=shared.example')).toHaveLength(2));
  });

  it('shows a failed backend as an error, not as a certificate', async () => {
    const failed = {
      ...cert('pkcs11'),
      key_id: '',
      subject: 'Certificates could not be read',
      issuer: '',
      not_before: '',
      not_after: '',
      algorithm: '',
      fingerprint: '',
      pem: '',
      error: 'token not present',
    };
    (window as any).go = {
      services: {
        CertificateService: {
          ListAllCertificates: vi.fn().mockResolvedValue([failed, cert('software')]),
        },
        AdminService: { ListBackends: vi.fn().mockResolvedValue([]) },
      },
    };

    const view = render(Certificates);

    await waitFor(() => expect(view.getAllByRole('alert')).toHaveLength(1));
    const alert = view.getByRole('alert');
    expect(alert).toHaveTextContent('pkcs11');
    expect(alert).toHaveTextContent('token not present');
    expect(alert.closest('.cert-list')).toBeNull();

    const rows = view.container.querySelectorAll('.cert-row');
    expect(rows).toHaveLength(1);
    expect(rows[0]).toHaveTextContent('CN=shared.example');
    expect(view.container.querySelector('.cert-count-badge')).toHaveTextContent(/^1$/);
    expect(view.getAllByText(/Expires:/)).toHaveLength(1);
    expect(view.queryByText(/Invalid Date/)).toBeNull();
  });

  it('does not call a failed backend empty', async () => {
    (window as any).go = {
      services: {
        CertificateService: {
          ListAllCertificates: vi
            .fn()
            .mockResolvedValue([{ ...cert('pkcs11'), error: 'token not present' }]),
        },
        AdminService: { ListBackends: vi.fn().mockResolvedValue([]) },
      },
    };

    const view = render(Certificates);

    await waitFor(() => expect(view.getAllByRole('alert')).toHaveLength(1));
    expect(view.queryByText('No Certificates Found')).toBeNull();
    expect(view.container.querySelector('.cert-row')).toBeNull();
    expect(view.container.querySelector('.cert-count-badge')).toBeNull();
  });
});
