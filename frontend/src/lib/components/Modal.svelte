<script context="module" lang="ts">
  import { get, writable } from 'svelte/store';
  import { setupComplete } from '$lib/stores/app';
  import { appLocked } from '$lib/stores/events';

  // The Escape action of each open dialog, the last opened one at the end.
  const openDialogs = writable<(() => void)[]>([]);

  // The z-index of the first open dialog. Each later one is one layer higher.
  // Toasts are at 2000 (Toast.svelte), so they stay above the first 1000 open
  // dialogs. Nothing here enforces that limit.
  const BASE_LAYER = 1000;

  // Counts the instances, so that each dialog is named by its own title.
  let instances = 0;

  // Escape is for the dialog on top only. Each Modal listens on the window, so
  // one event arrives here more than once: the first call marks it as handled.
  // A control in the dialog that used Escape itself has marked it as well.
  function handleKeydown(e: KeyboardEvent): void {
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    // The lock screen (AppLockOverlay.svelte) covers every dialog: the key is not for them.
    if (get(appLocked) && get(setupComplete)) return;
    const escapeTop = get(openDialogs).at(-1);
    if (!escapeTop) return;
    e.preventDefault();
    escapeTop();
  }
</script>

<script lang="ts">
  import { createEventDispatcher, onDestroy } from 'svelte';
  import Icon from './Icon.svelte';
  import { mdiClose } from '$lib/utils/icons';

  export let open: boolean = false;
  export let title: string = '';
  export let maxWidth: string = '480px';
  export let persistent: boolean = false;
  // Blocks every way to close the dialog here, the X button too. Set it only
  // while an operation runs that the user must not leave.
  export let busy: boolean = false;

  const titleId = `modal-title-${++instances}`;

  // Sent when the user closes the dialog here, not when the parent sets `open`.
  const dispatch = createEventDispatcher<{ close: void }>();

  function close(): void {
    if (!open || busy) return;
    open = false;
    dispatch('close');
  }

  // The backdrop and Escape do not close a persistent dialog.
  function dismiss(): void {
    if (!persistent) close();
  }

  function track(isOpen: boolean): void {
    const tracked = get(openDialogs).includes(dismiss);
    if (isOpen && !tracked) openDialogs.update((dialogs) => [...dialogs, dismiss]);
    if (!isOpen && tracked) openDialogs.update((dialogs) => dialogs.filter((d) => d !== dismiss));
  }

  $: track(open);
  // The dialog that gets Escape is also the one painted on top, whatever the
  // order of the dialogs in the document.
  $: layer = BASE_LAYER + $openDialogs.indexOf(dismiss);
  onDestroy(() => track(false));
</script>

<svelte:window on:keydown={handleKeydown} />

{#if open}
  <!-- svelte-ignore a11y-no-noninteractive-element-interactions -->
  <div class="modal-backdrop" style="z-index: {layer}" on:click={dismiss} on:keydown role="presentation">
    <!-- svelte-ignore a11y-no-noninteractive-element-interactions -->
    <div
      class="modal-surface"
      style="max-width: {maxWidth}"
      on:click|stopPropagation
      on:keydown|stopPropagation={handleKeydown}
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      {...$$restProps}
    >
      <div class="modal-header">
        <h2 id={titleId} class="text-title-large modal-title">{title}</h2>
        <button class="modal-close" on:click={close} disabled={busy} aria-label="Close dialog">
          <Icon path={mdiClose} size={20} />
        </button>
      </div>
      <div class="modal-body">
        <slot />
      </div>
      <div class="modal-actions">
        <slot name="actions" />
      </div>
    </div>
  </div>
{/if}

<style>
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background-color: var(--color-scrim-medium);
    display: flex;
    align-items: center;
    justify-content: center;
    animation: fade-in 200ms ease;
    padding: 24px;
  }

  .modal-surface {
    width: 100%;
    background-color: var(--color-surface-container-high);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-xl);
    animation: scale-in 200ms cubic-bezier(0.34, 1.56, 0.64, 1);
    overflow: hidden;
    max-height: calc(100vh - 48px);
    display: flex;
    flex-direction: column;
  }

  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 24px 24px 0 24px;
  }

  .modal-title {
    color: var(--color-on-surface);
    margin: 0;
  }

  .modal-close {
    width: 36px;
    height: 36px;
    border: none;
    border-radius: 50%;
    background: transparent;
    color: var(--color-on-surface-variant);
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background-color var(--transition-fast);
    flex-shrink: 0;
  }

  .modal-close:hover:not(:disabled) {
    background-color: var(--color-surface-variant);
  }

  .modal-close:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .modal-body {
    padding: 16px 24px;
    overflow-y: auto;
    flex: 1;
  }

  .modal-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    padding: 8px 24px 24px 24px;
  }

  .modal-actions:empty {
    display: none;
  }

  @keyframes fade-in {
    from { opacity: 0; }
    to { opacity: 1; }
  }

  @keyframes scale-in {
    from { opacity: 0; transform: scale(0.92); }
    to { opacity: 1; transform: scale(1); }
  }
</style>
