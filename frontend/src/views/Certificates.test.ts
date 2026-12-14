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
});
