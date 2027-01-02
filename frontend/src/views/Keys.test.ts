import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import Keys from './Keys.svelte';

const classical = ['rsa', 'ecdsa', 'ed25519', 'aes'];
const postQuantum = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-768', 'ML-KEM-1024'];

const capabilities = { Keys: true, Signing: true, Decryption: true, QuantumSigning: true, KeyEncapsulation: true };

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as any).go;
});

async function openDialog(algorithms: string[] | null, keys: unknown[] = []) {
  const GenerateKey = vi.fn().mockResolvedValue({ key_id: 'new-key' });
  const GetSupportedKeyTypes = vi.fn().mockResolvedValue(
    algorithms && { algorithms, purposes: [], curves: [], key_sizes: [] },
  );
  (window as any).go = {
    services: {
      KeyService: {
        GenerateKey,
        GetSupportedKeyTypes,
        ListBackends: vi.fn().mockResolvedValue([{ id: 'software', type: 'software', hardware_backed: false, capabilities }]),
        ListRegisteredBackends: vi.fn().mockResolvedValue([]),
        ListAllKeys: vi.fn().mockResolvedValue(keys),
      },
      SSHService: { ListKeys: vi.fn().mockResolvedValue([]) },
    },
  };
  const view = render(Keys);
  await waitFor(() => expect((window as any).go.services.SSHService.ListKeys).toHaveBeenCalled());
  await new Promise((resolve) => setTimeout(resolve, 0));
  await fireEvent.click(view.getAllByRole('button', { name: 'Generate Key' })[0]);
  await waitFor(() => expect(GetSupportedKeyTypes).toHaveBeenCalledWith('local', 'software'));
  return { view, GenerateKey };
}

const select = (label: string) => document.querySelector(`#${label}`) as HTMLSelectElement;
const offered = () => [...select('gen-algorithm').options].map((o) => o.value);

describe('Keys', () => {
  it.each([
    { purpose: 'SIGNING', names: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] },
    { purpose: 'ENCRYPTION', names: ['ML-KEM-768', 'ML-KEM-1024'] },
  ])('offers for $purpose the post-quantum names of the server and sends them unchanged', async ({ purpose, names }) => {
    const { view, GenerateKey } = await openDialog([...classical, ...postQuantum]);
    await fireEvent.change(select('gen-purpose'), { target: { value: purpose } });
    await waitFor(() => expect(offered().filter((a) => /^ml-/i.test(a))).toEqual(names));

    await fireEvent.change(select('gen-algorithm'), { target: { value: names[1] } });
    await fireEvent.input(view.getByLabelText('Key ID'), { target: { value: 'new-key' } });
    const buttons = view.getAllByRole('button', { name: /^Generate/ });
    await fireEvent.click(buttons[buttons.length - 1]);

    await waitFor(() => expect(GenerateKey).toHaveBeenCalledOnce());
    expect(GenerateKey).toHaveBeenCalledWith('local', expect.objectContaining({ purpose, algorithm: names[1] }));
  });

  it.each([
    { name: 'names none', algorithms: classical },
    { name: 'does not answer', algorithms: null },
  ])('offers only classical algorithms when the server $name', async ({ algorithms }) => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    await openDialog(algorithms);
    for (const purpose of ['SIGNING', 'ENCRYPTION']) {
      await fireEvent.change(select('gen-purpose'), { target: { value: purpose } });
      expect(offered()).toEqual(expect.arrayContaining(['ecdsa', 'rsa', 'ed25519']));
      expect(offered().filter((a) => /^ml-/i.test(a))).toEqual([]);
    }
  });

  it('shows a key under the algorithm name that the server gives', async () => {
    const { view } = await openDialog(classical, [
      { key_id: 'pq', key_type: 'SIGNING', algorithm: 'ML-DSA-65', backend: 'software' },
    ]);
    expect(view.getByText('ML-DSA-65')).toBeInTheDocument();
  });
});
