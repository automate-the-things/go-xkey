<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from './Icon.svelte';
  import { mdiAlertCircle } from '$lib/utils/icons';
  import { getStartupError } from '$lib/api/backend';
  import { startupError } from '$lib/stores/events';

  onMount(async () => {
    const message = await getStartupError();
    if (message) startupError.set(message);
  });
</script>

{#if $startupError}
  <div class="startup-error" role="alert" data-testid="startup-error">
    <Icon path={mdiAlertCircle} size={20} />
    <span class="startup-error-message text-body-medium">xKey could not start its services: {$startupError}</span>
  </div>
{/if}

<style>
  /* Same level as the lock overlay and later in the document: the reason must
     be readable while the app is locked. */
  .startup-error {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    z-index: 99998;
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    background-color: var(--color-security-danger-container);
    color: var(--color-on-security-danger-container);
    box-shadow: var(--shadow-lg);
  }

  .startup-error-message {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }
</style>
