import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, waitFor, cleanup } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import StartupErrorBanner from './StartupErrorBanner.svelte';
import { setupEventListeners, startupError } from '$lib/stores/events';

type Handler = (data: unknown) => void;

const message = 'data directory unavailable: /srv/xkey is a file';
let handlers: Record<string, Handler>;

// The app status has no startup_error field when nothing failed.
function installBackend(getStatus: () => Promise<{ startup_error?: string }>) {
  (window as any).go = { services: {}, gui: { App: { GetStatus: vi.fn(getStatus) } } };
}

beforeEach(async () => {
  handlers = {};
  (window as any).runtime = {
    EventsOn: (event: string, cb: Handler) => {
      handlers[event] = cb;
    },
  };
  startupError.set('');
  await setupEventListeners();
});

afterEach(() => {
  cleanup();
  delete (window as any).go;
  delete (window as any).runtime;
  vi.restoreAllMocks();
});

describe('StartupErrorBanner', () => {
  it('shows an error from before the window mounted', async () => {
    installBackend(() => Promise.resolve({ startup_error: message }));
    const view = render(StartupErrorBanner);
    await waitFor(() => expect(view.getByTestId('startup-error')).toHaveTextContent(message));
  });

  it('shows an error that comes as an event and removes it when it is gone', async () => {
    installBackend(() => Promise.resolve({}));
    const view = render(StartupErrorBanner);
    await tick();
    expect(view.queryByTestId('startup-error')).toBeNull();

    handlers['error']({ type: 'error', payload: { error: message }, time: '' });
    await waitFor(() => expect(view.getByTestId('startup-error')).toHaveTextContent(message));

    handlers['error']({ type: 'error', payload: { error: '' }, time: '' });
    await waitFor(() => expect(view.queryByTestId('startup-error')).toBeNull());
  });

  it('shows nothing when the backend cannot be asked', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    installBackend(() => Promise.reject(new Error('no backend')));
    const view = render(StartupErrorBanner);
    await waitFor(() => expect(logged).toHaveBeenCalled());
    expect(view.queryByTestId('startup-error')).toBeNull();
    expect(get(startupError)).toBe('');
  });
});
