<script lang="ts">
  import Button from './Button.svelte';
  import TouchButton from './TouchButton.svelte';
  import { callBackendWithError } from '$lib/api/backend';
  import { addNotification } from '$lib/stores/notifications';
  import { resolveTouch } from '$lib/stores/touch';
  import type { TouchRequestInfo } from '$lib/stores/touch';

  /**
   * The request to show, or null while there is none. The parent creates a new
   * prompt for each request ({#key}): what the prompt shows and what its
   * buttons answer is one request, taken once.
   */
  export let request: TouchRequestInfo | null = null;
  const shown = request;

  const answers = {
    approve: {
      noun: 'approval',
      send: (name: string) => callBackendWithError<boolean>('FIDO2DeviceService', 'ApproveTouchRequestByName', name),
    },
    deny: {
      noun: 'denial',
      send: (name: string) => callBackendWithError<boolean>('FIDO2DeviceService', 'DenyTouchRequestByName', name),
    },
  };

  let answering = false;

  const NO_ID = 'no relying party ID';

  /** The name that the caller chose, never without the ID or the statement that there is none. */
  function relyingParty({ rp_id, rp_name }: TouchRequestInfo): string {
    const id = rp_id || NO_ID;
    return rp_name && rp_name !== rp_id ? `${rp_name} (${id})` : id;
  }

  /** The rows below the relying party ID. A caller can fill each with a long text. */
  const rows = shown
    ? [
        { label: 'Operation', value: shown.operation },
        { label: 'Relying party', value: shown.rp_name && relyingParty(shown) },
        { label: 'User', value: shown.user_name },
      ].filter(({ value }) => value)
    : [];

  /** The rows whose text needs more lines than the prompt gives it, and those shown in full. */
  let cut: Record<string, boolean> = {};
  let expanded: Record<string, boolean> = {};

  function measure(node: HTMLElement, label: string): void {
    cut[label] = node.scrollHeight > node.clientHeight;
  }

  async function answer(kind: keyof typeof answers): Promise<void> {
    if (!shown || answering) return;
    answering = true;
    const { send, noun } = answers[kind];
    const { result, error } = await send(shown.request);
    // The backend sends fido2:touch_resolved, which closes the prompt.
    if (result) return;

    if (result === false) {
      addNotification('warning',
        `Your ${noun} came too late: the request of ${relyingParty(shown)} (${shown.operation}) is no longer open`);
      resolveTouch(shown.request);
    } else {
      addNotification('error', `Touch ${noun} failed: ${error || 'is the authenticator running?'}`);
    }
    answering = false;
  }
</script>

<div class="touch-prompt-anchor">
  <TouchButton pending={shown !== null} onTouch={() => answer('approve')} />
  {#if shown}
    <div class="touch-prompt" role="group" aria-label="Touch request" data-testid="touch-prompt">
      <dl class="details">
        <dt>Relying party ID</dt>
        <dd class="rp-id" class:missing={!shown.rp_id} data-testid="touch-rp-id">{shown.rp_id || NO_ID}</dd>
        {#each rows as { label, value } (label)}
          <dt>{label}</dt>
          <dd>
            <div class="value" class:clamped={!expanded[label]} use:measure={label}>{value}</div>
            {#if cut[label]}
              <button
                type="button"
                class="more"
                aria-expanded={!!expanded[label]}
                aria-label="{expanded[label] ? 'Show less' : 'Show all'}: {label}"
                on:click={() => (expanded[label] = !expanded[label])}
              >
                {expanded[label] ? 'Show less' : 'Show all'}
              </button>
            {/if}
          </dd>
        {/each}
      </dl>
      <div class="actions">
        <Button variant="outline" disabled={answering} on:click={() => answer('deny')}>Deny</Button>
        <Button disabled={answering} on:click={() => answer('approve')}>Approve</Button>
      </div>
    </div>
  {/if}
</div>

<style>
  .touch-prompt-anchor {
    position: relative;
  }

  .touch-prompt {
    position: absolute;
    top: calc(100% + 8px);
    right: 0;
    z-index: 50;
    display: flex;
    flex-direction: column;
    width: 320px;
    /* The app header (48px), the gap below it and a margin at the bottom. */
    max-height: calc(100vh - 72px);
    padding: 16px;
    border: 1px solid var(--color-primary);
    border-radius: var(--radius-md);
    background: var(--color-surface);
    color: var(--color-on-surface);
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
  }

  /* A prompt that is too high scrolls here, so that the buttons stay in view. */
  .details {
    flex: 0 1 auto;
    min-height: 0;
    overflow-y: auto;
    scrollbar-gutter: stable;
    margin: 0 0 16px;
    font-size: 13px;
    line-height: 18px;
  }

  dt {
    color: var(--color-on-surface-variant);
  }

  dd {
    margin: 0 0 8px;
    overflow-wrap: anywhere;
  }

  .rp-id {
    font-weight: 600;
  }

  .rp-id.missing {
    font-weight: 400;
    font-style: italic;
  }

  .clamped {
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 3;
    line-clamp: 3;
    overflow: hidden;
  }

  .more {
    padding: 0;
    border: none;
    background: none;
    color: var(--color-primary);
    font: inherit;
    cursor: pointer;
  }

  .actions {
    display: flex;
    flex-shrink: 0;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
