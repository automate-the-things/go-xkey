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

  function relyingParty({ rp_id, rp_name }: TouchRequestInfo): string {
    return rp_name && rp_id && rp_name !== rp_id ? `${rp_name} (${rp_id})` : rp_name || rp_id;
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
        <dt>Operation</dt>
        <dd>{shown.operation}</dd>
        <dt>Relying party</dt>
        <dd>{relyingParty(shown)}</dd>
        {#if shown.user_name}
          <dt>User</dt>
          <dd>{shown.user_name}</dd>
        {/if}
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
    width: 320px;
    padding: 16px;
    border: 1px solid var(--color-primary);
    border-radius: var(--radius-md);
    background: var(--color-surface);
    color: var(--color-on-surface);
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
  }

  .details {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 4px 12px;
    margin: 0 0 16px;
    font-size: 13px;
  }

  dt {
    color: var(--color-on-surface-variant);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
