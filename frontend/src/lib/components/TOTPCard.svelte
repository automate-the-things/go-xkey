<script lang="ts">
  import { onDestroy } from 'svelte';
  import Card from './Card.svelte';
  import Icon from './Icon.svelte';
  import ProgressRing from './ProgressRing.svelte';
  import Button from './Button.svelte';
  import { mdiContentCopy, mdiCheckCircle, mdiDelete } from '$lib/utils/icons';
  import { formatTOTPCode } from '$lib/utils/format';
  import { isHOTP } from '$lib/stores/oath';
  import type { OATHAccount } from '$lib/stores/oath';

  export let account: OATHAccount;
  export let code: string = '';
  export let timeRemaining: number = 30;
  export let period: number = 30;
  /** Asks for the next code of an HOTP account. Each call uses up a counter. */
  export let onNextCode: ((accountId: string) => void) | null = null;
  /** True while the next HOTP code is being made. */
  export let busy: boolean = false;
  /** Copies the code, and answers whether that worked. */
  export let onCopy: ((code: string) => Promise<boolean>) | null = null;
  export let onDelete: ((accountId: string) => void) | null = null;

  let copied = false;
  let copyTimeout: ReturnType<typeof setTimeout> | null = null;
  let confirmDelete = false;

  $: progress = timeRemaining / period;
  $: displayCode = code ? formatTOTPCode(code) : '--- ---';
  $: hotp = isHOTP(account);
  $: isLow = !hotp && timeRemaining <= 5;
  $: initial = account.issuer ? account.issuer.charAt(0).toUpperCase() : '?';

  // The number of the newest copy. An answer to an older one is dropped.
  let lastCopy = 0;

  /** Takes back the confirmation, and drops the answer of a running copy. */
  function resetCopy(): void {
    lastCopy++;
    copied = false;
    if (copyTimeout) clearTimeout(copyTimeout);
    copyTimeout = null;
  }

  async function handleCopy(): Promise<void> {
    if (!code || !onCopy) return;
    resetCopy();
    const copy = lastCopy;
    const ok = await onCopy(code);
    if (!ok || copy !== lastCopy) return;
    copied = true;
    copyTimeout = setTimeout(() => { copied = false; }, 2000);
  }

  // The code the card showed last. The statement below can also run when only
  // another property was updated, so the values are compared.
  let shownCode = code;

  /** Ends the copy of a code that the card no longer shows. */
  function handleCode(next: string): void {
    if (next === shownCode) return;
    shownCode = next;
    resetCopy();
  }

  $: handleCode(code);

  onDestroy(resetCopy);

  function handleDelete(): void {
    if (!confirmDelete) {
      confirmDelete = true;
      setTimeout(() => { confirmDelete = false; }, 3000);
      return;
    }
    onDelete?.(account.id);
    confirmDelete = false;
  }
</script>

<Card variant="elevated">
  <div class="totp-card">
    <div class="totp-header">
      <div class="totp-issuer-icon">
        <span class="text-title-medium">{initial}</span>
      </div>
      <div class="totp-info">
        <span class="text-title-small totp-issuer">{account.issuer}</span>
        <span class="text-body-small totp-account">{account.accountName}</span>
      </div>
    </div>

    <div class="totp-code-row">
      <div class="totp-code-container">
        <span class="totp-code" class:totp-code-low={isLow}>{displayCode}</span>
      </div>
      {#if hotp}
        <Button variant="secondary" size="sm" disabled={busy} on:click={() => onNextCode?.(account.id)}>
          Next code
        </Button>
      {:else}
        <div class="totp-timer">
          <ProgressRing progress={progress} size={44} strokeWidth={3}>
            <text
              x="22"
              y="22"
              text-anchor="middle"
              dominant-baseline="central"
              class="timer-text"
              fill={isLow ? 'var(--color-error)' : 'var(--color-on-surface-variant)'}
            >
              {timeRemaining}
            </text>
          </ProgressRing>
        </div>
      {/if}
    </div>

    <div class="totp-actions">
      <button class="totp-copy" class:totp-copied={copied} on:click={handleCopy} aria-label="Copy code">
        <Icon path={copied ? mdiCheckCircle : mdiContentCopy} size={18} />
        <span class="text-label-medium">{copied ? 'Copied' : 'Copy'}</span>
      </button>
      <button class="totp-delete" class:totp-delete-confirm={confirmDelete} on:click={handleDelete} aria-label="Delete account">
        <Icon path={mdiDelete} size={18} />
        <span class="text-label-medium">{confirmDelete ? 'Confirm?' : 'Delete'}</span>
      </button>
    </div>
  </div>
</Card>

<style>
  .totp-card {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .totp-header {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .totp-issuer-icon {
    width: 40px;
    height: 40px;
    border-radius: var(--radius-md);
    background: var(--gradient-secondary);
    color: var(--color-on-secondary);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    font-weight: 600;
  }

  .totp-info {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .totp-issuer {
    color: var(--color-on-surface);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .totp-account {
    color: var(--color-on-surface-variant);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .totp-code-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }

  .totp-code-container {
    flex: 1;
  }

  .totp-code {
    font-family: var(--font-mono);
    font-size: 32px;
    font-weight: 600;
    letter-spacing: 4px;
    color: var(--color-on-surface);
    transition: color var(--transition-fast);
  }

  .totp-code-low {
    color: var(--color-error);
    animation: pulse-indicator 0.5s ease-in-out infinite;
  }

  .timer-text {
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 600;
  }

  .totp-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .totp-copy, .totp-delete {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 8px 16px;
    border: 1px solid var(--color-outline-variant);
    border-radius: var(--radius-full);
    background: transparent;
    color: var(--color-on-surface-variant);
    cursor: pointer;
    font-family: var(--font-sans);
    transition: background-color var(--transition-fast),
                color var(--transition-fast),
                border-color var(--transition-fast);
  }

  .totp-copy:hover, .totp-delete:hover {
    background-color: var(--color-surface-container);
    border-color: var(--color-outline);
  }

  .totp-copied {
    color: var(--color-security-verified);
    border-color: var(--color-security-verified);
  }

  .totp-delete:hover {
    color: var(--color-error);
    border-color: var(--color-error);
  }

  .totp-delete-confirm {
    color: var(--color-error);
    border-color: var(--color-error);
    background-color: var(--color-security-danger-container);
  }

  @keyframes pulse-indicator {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.5; }
  }
</style>
