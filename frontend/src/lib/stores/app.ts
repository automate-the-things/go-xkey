import { writable, derived } from 'svelte/store';

export interface AppState {
  currentView: string;
  sidebarCollapsed: boolean;
  isAdmin: boolean;
  version: string;
  modalOpen: boolean;
  modalComponent: string | null;
  modalProps: Record<string, unknown>;
  setupComplete: boolean;
  devToolsEnabled: boolean;
  tpmAvailable: boolean;
  /** Stateful PIV backend selection — persists across view navigation. */
  pivBackend: string;
}

const initialState: AppState = {
  currentView: 'dashboard',
  sidebarCollapsed: false,
  isAdmin: false,
  version: '0.1.0',
  modalOpen: false,
  modalComponent: null,
  modalProps: {},
  setupComplete: true,
  devToolsEnabled: true,
  tpmAvailable: false,
  pivBackend: '',
};

export const appState = writable<AppState>(initialState);

export const currentView = derived(appState, ($s) => $s.currentView);
export const sidebarCollapsed = derived(appState, ($s) => $s.sidebarCollapsed);
export const isAdmin = derived(appState, ($s) => $s.isAdmin);
export const isModalOpen = derived(appState, ($s) => $s.modalOpen);
export const setupComplete = derived(appState, ($s) => $s.setupComplete);
export const devToolsEnabled = derived(appState, ($s) => $s.devToolsEnabled);
export const tpmAvailable = derived(appState, ($s) => $s.tpmAvailable);
export const pivBackend = derived(appState, ($s) => $s.pivBackend);

export function navigateTo(view: string): void {
  appState.update((s) => ({ ...s, currentView: view }));
}

export function toggleSidebar(): void {
  appState.update((s) => ({ ...s, sidebarCollapsed: !s.sidebarCollapsed }));
}

export function collapseSidebar(): void {
  appState.update((s) => ({ ...s, sidebarCollapsed: true }));
}

export function expandSidebar(): void {
  appState.update((s) => ({ ...s, sidebarCollapsed: false }));
}

export function openModal(component: string, props: Record<string, unknown> = {}): void {
  appState.update((s) => ({
    ...s,
    modalOpen: true,
    modalComponent: component,
    modalProps: props,
  }));
}

export function closeModal(): void {
  appState.update((s) => ({
    ...s,
    modalOpen: false,
    modalComponent: null,
    modalProps: {},
  }));
}

export function setAdmin(value: boolean): void {
  appState.update((s) => ({ ...s, isAdmin: value }));
}

export function setSetupComplete(value: boolean): void {
  appState.update((s) => ({ ...s, setupComplete: value }));
}

export function setDevToolsEnabled(value: boolean): void {
  appState.update((s) => ({ ...s, devToolsEnabled: value }));
}

export function setTPMAvailable(value: boolean): void {
  appState.update((s) => ({ ...s, tpmAvailable: value }));
}

export function setPIVBackend(backend: string): void {
  appState.update((s) => ({ ...s, pivBackend: backend }));
}

/** Counts the requests that set or read the PIV backend of the service. */
let pivChoiceRequests = 0;

/**
 * Starts a request that sets or reads the PIV backend of the service. The
 * count is here because a request can outlive the page that made it.
 */
export function newPIVChoiceRequest(): number {
  return ++pivChoiceRequests;
}

/**
 * Choices of a PIV backend that the service has not answered yet. While there
 * is one, the slots can be those of either backend. It is here because a choice
 * can outlive the page that made it.
 */
const pendingPIVChoiceCount = writable(0);
export const pendingPIVChoices = { subscribe: pendingPIVChoiceCount.subscribe };

/** Runs a choice of a PIV backend, which is pending until choose has ended. */
export async function trackPIVChoice(choose: () => Promise<void>): Promise<void> {
  pendingPIVChoiceCount.update((n) => n + 1);
  try {
    await choose();
  } finally {
    pendingPIVChoiceCount.update((n) => n - 1);
  }
}

/** Reports whether no other request started since: only then its answer counts. */
export function isLatestPIVChoiceRequest(request: number): boolean {
  return request === pivChoiceRequests;
}
