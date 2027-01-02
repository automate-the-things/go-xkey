import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import { textToBase64 } from '$lib/utils/encoding';
import AuditLog from './AuditLog.svelte';

/**
 * The audit log view exports what its operation, device and status filters
 * select, and saves the returned bytes as a file.
 */

function entry(overrides: Record<string, unknown>) {
  return {
    timestamp: '2026-01-01T00:00:00Z', operation: 'sign_request', backend: 'tpm2', key_id: 'k1',
    device_id: 'd1', device_name: 'Old name', success: true, duration_ms: 1, ...overrides,
  };
}

const log = [
  entry({}),
  entry({ timestamp: '2026-01-02T00:00:00Z', device_name: 'Phone', success: false, error: 'denied' }),
  entry({ timestamp: '2026-01-03T00:00:00Z', operation: 'key_created', device_id: '', device_name: '' }),
];

function installMock(ExportEntries = vi.fn().mockResolvedValue(textToBase64('[]'))) {
  (window as any).go = {
    services: { AuditService: { GetEntries: vi.fn().mockResolvedValue(log), ExportEntries } },
  };
  return ExportEntries;
}

function shown(): string[][] {
  return get(notifications).map((n) => [n.type, n.message]);
}

function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

async function openView() {
  const view = render(AuditLog);
  await waitFor(() => expect(view.getByText('3 event(s) found')).toBeInTheDocument());
  const [operation, device, status] = [...view.container.querySelectorAll('.audit-filters select')] as HTMLSelectElement[];
  return { view, operation, device, status };
}

async function exportFrom(view: Awaited<ReturnType<typeof openView>>['view'], format = 'json'): Promise<void> {
  await fireEvent.click(view.getByText('Export'));
  const dialog = view.getByRole('dialog');
  await fireEvent.change(within(dialog).getByLabelText('Export format'), { target: { value: format } });
  await fireEvent.click(within(dialog).getByText('Export'));
}

const originalCreate = URL.createObjectURL;
const originalRevoke = URL.revokeObjectURL;
let blobs: Blob[] = [];
let filenames: string[] = [];

beforeEach(() => {
  blobs = [];
  filenames = [];
  URL.createObjectURL = vi.fn((blob: Blob) => {
    blobs.push(blob);
    return 'blob:audit';
  }) as unknown as typeof URL.createObjectURL;
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    filenames.push(this.download);
  });
});

afterEach(() => {
  cleanup();
  clearAllNotifications();
  delete (window as any).go;
  vi.restoreAllMocks();
  URL.createObjectURL = originalCreate;
  URL.revokeObjectURL = originalRevoke;
});

describe('Audit log export', () => {
  it('sends the filters chosen in the view', async () => {
    const ExportEntries = installMock();
    const { view, operation, device, status } = await openView();
    await fireEvent.change(operation, { target: { value: 'sign_request' } });
    await fireEvent.change(device, { target: { value: 'd1' } });
    await waitFor(() => expect(view.getByText('2 event(s) found')).toBeInTheDocument());
    await fireEvent.change(status, { target: { value: 'failure' } });
    await waitFor(() => expect(view.getByText('1 event(s) found')).toBeInTheDocument());
    await exportFrom(view);
    await waitFor(() => expect(ExportEntries).toHaveBeenCalledWith(
      'json', { operation: 'sign_request', device_id: 'd1', success: false },
    ));
  });

  it('sends the success status, and nothing for a filter left on all', async () => {
    const ExportEntries = installMock();
    const { view, status } = await openView();
    await exportFrom(view);
    await waitFor(() => expect(ExportEntries).toHaveBeenLastCalledWith('json', {}));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());

    await fireEvent.change(status, { target: { value: 'success' } });
    await exportFrom(view);
    await waitFor(() => expect(ExportEntries).toHaveBeenLastCalledWith('json', { success: true }));
  });

  it('lists a renamed device once, under its latest name', async () => {
    installMock();
    const { device } = await openView();
    expect([...device.options].map((o) => [o.value, o.text])).toEqual([['all', 'All devices'], ['d1', 'Phone']]);
  });

  it('counts the exported events without the search text, and says so', async () => {
    installMock();
    const { view } = await openView();
    await fireEvent.input(view.getByPlaceholderText('Search events...'), { target: { value: 'key_created' } });
    await waitFor(() => expect(view.getByText('1 event(s) found')).toBeInTheDocument());
    await fireEvent.click(view.getByText('Export'));
    expect(view.getByRole('dialog')).toHaveTextContent('Exporting 3 event(s) matching your current filters.');
    expect(view.getByRole('dialog')).toHaveTextContent('The search text does not limit the export.');
  });

  it.each([
    ['json', 'application/json', '[{"device_name":"Téléphone"}]'],
    ['csv', 'text/csv', 'timestamp,device_name\n2026-01-01T00:00:00Z,Téléphone\n'],
  ])('saves the returned bytes as a %s file', async (format, type, content) => {
    installMock(vi.fn().mockResolvedValue(textToBase64(content)));
    const { view } = await openView();
    await exportFrom(view, format);
    await waitFor(() => expect(shown()).toEqual([['success', `Audit log exported as ${format.toUpperCase()}`]]));
    expect(filenames).toHaveLength(1);
    expect(filenames[0]).toMatch(new RegExp(`^audit-log-\\d{4}-\\d{2}-\\d{2}\\.${format}$`));
    expect(blobs[0].type).toBe(type);
    expect(await readBlob(blobs[0])).toBe(content);
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:audit'));
    expect(document.querySelector('a[download]')).toBeNull();
  });

  it('shows the error of a failed export and saves no file', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    installMock(vi.fn().mockRejectedValue('no audit entries'));
    const { view } = await openView();
    await exportFrom(view);
    await waitFor(() => expect(shown()).toEqual([['error', 'no audit entries']]));
    expect(filenames).toEqual([]);
  });

  it('shows an error, and saves no file, when the export is empty', async () => {
    installMock(vi.fn().mockResolvedValue(''));
    const { view } = await openView();
    await exportFrom(view);
    await waitFor(() => expect(shown()).toEqual([['error', 'Failed to export audit log']]));
    expect(filenames).toEqual([]);
  });
});

// Also passes on the old code, which already reported a null answer.
describe('unchanged behaviour', () => {
  it('shows an error when the export gives no bytes', async () => {
    installMock(vi.fn().mockResolvedValue(null));
    const { view } = await openView();
    await exportFrom(view);
    await waitFor(() => expect(shown()).toEqual([['error', 'Failed to export audit log']]));
    expect(filenames).toEqual([]);
  });
});
