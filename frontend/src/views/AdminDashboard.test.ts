import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import AdminDashboard from './AdminDashboard.svelte';

function installMock(status: Record<string, unknown>): void {
  (window as any).go = {
    services: {
      PINService: { GetPINStatus: vi.fn().mockResolvedValue(null) },
      TPMService: { GetStatus: vi.fn().mockResolvedValue(status) },
    },
  };
}

const status = {
  available: true, device_exists: true, provisioned: true, status_level: 'ready',
  manufacturer: 'Example TPM Maker', firmware_version: '7.85', device_path: '/dev/example-tpm',
};

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

describe('AdminDashboard TPM card', () => {
  it('shows the values of GetStatus', async () => {
    installMock(status);
    const view = render(AdminDashboard);
    expect(await view.findByText('Example TPM Maker')).toBeInTheDocument();
    expect(view.getByText('7.85')).toBeInTheDocument();
    expect(view.getByText('Provisioned').parentElement).toHaveTextContent('Yes');
  });

  it('shows why a detected TPM is not initialized', async () => {
    installMock({ ...status, available: false, init_error: 'example init error' });
    const view = render(AdminDashboard);
    expect(await view.findByText(/example init error/)).toBeInTheDocument();
    expect(view.getByText('/dev/example-tpm')).toBeInTheDocument();
  });
});
