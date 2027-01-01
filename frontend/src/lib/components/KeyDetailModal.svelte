<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import Button from './Button.svelte';
  import Modal from './Modal.svelte';
  import { mdiFingerprint, mdiShieldCheckOutline, mdiExport, mdiDelete, mdiRefresh } from '$lib/utils/icons';
  import { callBackend, callBackendVoid } from '$lib/api/backend';
  import { addNotification } from '$lib/stores/notifications';
  import type { RemoteKeyInfo } from '$lib/api/backend';

  export let open = false;
  export let key: RemoteKeyInfo | null = null;

  const dispatch = createEventDispatcher();

  // An operation on the key runs: the dialog stays open until it is done.
  let busy = false;

  function handleClose(): void {
    open = false;
    dispatch('close');
  }

  async function handleSign(): Promise<void> {
    if (!key) return;
    addNotification('info', `Sign operation for ${key.key_id} - use API directly`);
  }

  async function handleExport(): Promise<void> {
    if (!key) return;
    busy = true;
    const result = await callBackend<string>('KeyService', 'ExportKey', 'local', key.backend, key.key_id, 'pem');
    busy = false;
    if (result) {
      addNotification('success', `Key exported: ${key.key_id}`);
    }
  }

  async function handleRotate(): Promise<void> {
    if (!key) return;
    busy = true;
    const result = await callBackend<RemoteKeyInfo>('KeyService', 'RotateKey', 'local', key.backend, key.key_id);
    busy = false;
    if (result) {
      addNotification('success', `Key rotated: ${key.key_id}`);
      dispatch('refresh');
    }
  }

  async function handleAttest(): Promise<void> {
    if (!key) return;
    busy = true;
    const result = await callBackend<unknown>('KeyService', 'AttestKey', 'local', key.backend, key.key_id, '');
    busy = false;
    if (result) {
      addNotification('success', `Attestation complete for ${key.key_id}`);
    }
  }

  async function handleDelete(): Promise<void> {
    if (!key) return;
    busy = true;
    await callBackendVoid('KeyService', 'DeleteKey', 'local', key.backend, key.key_id);
    busy = false;
    addNotification('info', `Key deleted: ${key.key_id}`);
    dispatch('refresh');
    handleClose();
  }
</script>

<Modal open={open && key !== null} title="Key Details" maxWidth="520px" {busy} on:close={handleClose}>
  {#if key}
    <div class="dialog-body">
      <div class="detail-row">
        <span class="text-label-small detail-label">KEY ID</span>
        <span class="text-body-medium font-mono">{key.key_id}</span>
      </div>
      <div class="detail-row">
        <span class="text-label-small detail-label">TYPE</span>
        <span class="text-body-medium">{key.key_type}</span>
      </div>
      <div class="detail-row">
        <span class="text-label-small detail-label">ALGORITHM</span>
        <span class="text-body-medium font-mono">{key.algorithm}</span>
      </div>
      <div class="detail-row">
        <span class="text-label-small detail-label">BACKEND</span>
        <span class="text-body-medium">{key.backend}</span>
      </div>
      {#if key.public_key_pem}
        <div class="detail-row">
          <span class="text-label-small detail-label">PUBLIC KEY</span>
          <pre class="public-key-pem">{key.public_key_pem}</pre>
        </div>
      {/if}
    </div>
  {/if}

  <div class="action-grid" slot="actions">
    <Button variant="primary" icon={mdiFingerprint} disabled={busy} on:click={handleSign}>Sign</Button>
    <Button variant="secondary" icon={mdiShieldCheckOutline} disabled={busy} on:click={handleAttest}>Attest</Button>
    <Button variant="outline" icon={mdiExport} disabled={busy} on:click={handleExport}>Export</Button>
    <Button variant="outline" icon={mdiRefresh} disabled={busy} on:click={handleRotate}>Rotate</Button>
    <Button variant="outline" icon={mdiDelete} disabled={busy} on:click={handleDelete}>Delete</Button>
  </div>
</Modal>

<style>
  .dialog-body {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .detail-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .detail-label {
    color: var(--color-on-surface-variant);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  .public-key-pem {
    margin: 0;
    padding: 12px;
    background-color: var(--color-surface-container);
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--color-on-surface);
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
  }

  .action-grid {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }
</style>
