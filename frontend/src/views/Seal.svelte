<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import GradientHeader from '$lib/components/GradientHeader.svelte';
  import ViewToolbar from '$lib/components/ViewToolbar.svelte';
  import Card from '$lib/components/Card.svelte';
  import Button from '$lib/components/Button.svelte';
  import DataTable from '$lib/components/DataTable.svelte';
  import EmptyState from '$lib/components/EmptyState.svelte';
  import Icon from '$lib/components/Icon.svelte';
  import Modal from '$lib/components/Modal.svelte';
  import Input from '$lib/components/Input.svelte';
  import BackendBadge from '$lib/components/BackendBadge.svelte';
  import SealPolicyPicker from '$lib/components/SealPolicyPicker.svelte';
  import { mdiFilter } from '$lib/utils/icons';
  import { textToBase64 } from '$lib/utils/encoding';
  import {
    mdiPlus, mdiLockOutline, mdiDelete,
    mdiShieldCheckOutline, mdiContentCopy, mdiShieldOutline, mdiAlert
  } from '$lib/utils/icons';
  import { addNotification } from '$lib/stores/notifications';
  import { appLocked } from '$lib/stores/events';
  import { isWailsAvailable, callBackend, callBackendVoid, callBackendVoidWithError, callBackendWithError } from '$lib/api/backend';
  import type { SealedBlobEntry, SealRequest } from '$lib/api/backend';
  import type { SealerInfo } from '$lib/types/setup';

  /** A sealing backend; error says why its check failed. */
  type SealerStatus = SealerInfo & { error?: string };

  let blobs: SealedBlobEntry[] = [];
  let canSeal = false;
  let loading = true;
  let selectedBackend: string = 'all';
  let availableSealers: SealerStatus[] = [];
  // Backends whose own check failed; the others can still be used.
  let failedSealers: SealerStatus[] = [];

  // Why each part of the last load failed; null when it did not.
  let listError: string | null = null;
  let canSealError: string | null = null;
  let sealersError: string | null = null;

  // Number of the newest load; an older one that ends later is discarded.
  let loadSeq = 0;

  // Seal dialog
  let showSealDialog = false;
  let sealLabel = '';
  let sealData = '';
  let sealTPMPolicy = 'platform';
  let sealRequirePassword = false;
  let sealPassword = '';
  let sealPasswordConfirm = '';
  let sealing = false;
  let sealBackend: string = '';
  let sealStorageType: string = 'disk';

  // Effective backend: use sealBackend directly, fallback to first available
  $: effectiveBackend = sealBackend || (availableSealers.length > 0 ? availableSealers[0].id : '');

  // Reset the TPM-only storage type when switching away from TPM2
  $: if (effectiveBackend !== 'tpm2' && sealStorageType === 'nvram') {
    sealStorageType = 'disk';
  }

  // Clipboard / auto-clear timeout (seconds), loaded from backend config
  let clipboardTimeout = 30;

  // Unseal dialog
  let showUnsealDialog = false;
  let unsealBlobId = '';
  let unsealBlobLabel = '';
  let unsealedData = '';
  let unsealing = false;
  let unsealTimer: ReturnType<typeof setTimeout> | null = null;

  // Password unseal dialog
  let showPasswordUnsealDialog = false;
  let unsealPassword = '';
  let pendingUnsealId = '';
  let pendingUnsealLabel = '';
  let passwordUnsealReason = '';

  // Delete confirmation
  let showDeleteConfirm = false;
  let deleteBlobId = '';
  let deleteBlobLabel = '';
  let showBulkDeleteConfirm = false;
  // A deletion runs, single or bulk; no second one starts before it ends.
  let deleting = false;

  // Selection state for table
  let selectedBlobIds: Set<string> = new Set();

  /**
   * Loads the sealed data and the sealing backends. Each failure is kept
   * apart, so that a list that cannot be read is not shown as an empty one,
   * and a failed backend check does not hide the list.
   *
   * After a seal or a deletion it is called with keepList: the list on the
   * screen stays while it runs, and also when the new one cannot be read. It
   * replaces a load that began before the change and does not know of it.
   */
  async function loadData(keepList = false): Promise<void> {
    const seq = ++loadSeq;
    if (!isWailsAvailable()) {
      loading = false;
      return;
    }

    if (!keepList) {
      loading = true;
    }

    const [configResult, blobResult, canSealResult, sealersResult] = await Promise.all([
      callBackend<{ clipboard_timeout: number }>('AppService', 'GetConfig'),
      callBackendWithError<SealedBlobEntry[] | null>('SealService', 'ListBlobs'),
      callBackendWithError<boolean>('SealService', 'CanSeal'),
      callBackendWithError<SealerStatus[] | null>('SealService', 'AvailableSealers'),
    ]);

    if (seq !== loadSeq) return;

    if (keepList && blobResult.error !== undefined) {
      addNotification('error', `Failed to read the sealed data again: ${blobResult.error}`, 0);
    } else {
      listError = blobResult.error ?? null;
      blobs = blobResult.result ?? [];
    }
    canSealError = canSealResult.error ?? null;
    sealersError = sealersResult.error ?? null;

    canSeal = canSealResult.result ?? false;
    const sealers = sealersResult.result ?? [];
    availableSealers = sealers.filter(s => s.available);
    failedSealers = sealers.filter(s => s.error);
    if (listError !== null) {
      // The rows are no longer on the screen: do not leave them selected.
      selectedBlobIds = new Set();
    }

    if (configResult?.clipboard_timeout && configResult.clipboard_timeout > 0) {
      clipboardTimeout = configResult.clipboard_timeout;
    }

    loading = false;
  }

  onMount(() => {
    loadData();
  });

  // Re-fetch sealed blob data when the app unlocks.
  const unsubLock = appLocked.subscribe((locked) => {
    if (!locked) {
      loadData();
    }
  });
  onDestroy(unsubLock);

  // Rows whose deletion reported an error. ListBlobs skips a record that it
  // cannot read or that is out of view for now, so a row that is not in the
  // list says nothing about the removal. These rows stay, so that the deletion
  // can be tried again, until one succeeds or finds nothing left to delete.
  let unconfirmed: SealedBlobEntry[] = [];
  $: rows = [...blobs, ...unconfirmed.filter(u => !blobs.some(b => b.id === u.id))];

  // Filter rows by selected sealer backend.
  $: filteredBlobs = selectedBackend === 'all'
    ? rows
    : rows.filter(b => b.backend_id === selectedBackend);

  // A bulk delete must not reach an entry that is not on the screen.
  $: deselectHidden(filteredBlobs);

  function deselectHidden(shown: SealedBlobEntry[]): void {
    selectedBlobIds = new Set(shown.map(b => b.id).filter(id => selectedBlobIds.has(id)));
  }

  // The text of ErrSealBlobNotFound: there is nothing left to delete.
  const blobNotFound = 'sealed blob not found';

  // Deletes the blobs one after the other and reads the list again. Returns
  // the number deleted without an error. All errors go in one notification,
  // because the store keeps only the last few.
  async function deleteBlobs(targets: { id: string; label: string }[]): Promise<number> {
    deleting = true;
    let deleted = 0;
    const gone = new Set<string>();
    const failed = new Set<string>();
    const errors: string[] = [];
    for (const { id, label } of targets) {
      const { ok, error } = await callBackendVoidWithError('SealService', 'DeleteBlob', id);
      if (ok) {
        deleted++;
      }
      if (ok || error?.includes(blobNotFound)) {
        gone.add(id);
      } else {
        failed.add(id);
      }
      if (!ok) {
        errors.push(`"${label}" (${id}): ${error || 'unknown error'}`);
      }
    }
    unconfirmed = [
      ...unconfirmed.filter(b => !gone.has(b.id) && !failed.has(b.id)),
      ...rows.filter(b => failed.has(b.id)),
    ];
    blobs = blobs.filter(b => !gone.has(b.id));
    // What could not be deleted stays selected, so that it can be tried again.
    selectedBlobIds = new Set([...selectedBlobIds].filter(id => !gone.has(id)));
    await loadData(true);
    deleting = false;

    if (errors.length > 0) {
      addNotification('error', `Deleting sealed data reported an error: ${errors.join('; ')}`, 0);
    }
    return deleted;
  }

  async function handleBulkDelete(): Promise<void> {
    if (deleting) return;
    const targets = filteredBlobs.filter(b => selectedBlobIds.has(b.id));
    if (targets.length === 0) return;

    showBulkDeleteConfirm = false;
    const deleted = await deleteBlobs(targets);
    if (deleted > 0) {
      addNotification('info', `Deleted ${deleted} sealed blob(s)`);
    }
  }

  async function handleSeal(): Promise<void> {
    if (!sealLabel.trim()) {
      addNotification('error', 'Label is required');
      return;
    }
    if (!sealData.trim()) {
      addNotification('error', 'Data is required');
      return;
    }

    if (sealRequirePassword) {
      if (!sealPassword) {
        addNotification('error', 'Password is required');
        return;
      }
      if (sealPassword.length < 8) {
        addNotification('error', 'Password must be at least 8 characters');
        return;
      }
      if (sealPassword !== sealPasswordConfirm) {
        addNotification('error', 'Passwords do not match');
        return;
      }
    }

    sealing = true;

    const encoded = textToBase64(sealData);

    const req: SealRequest = {
      label: sealLabel,
      data: encoded,
      tpm_policy: effectiveBackend === 'tpm2' ? sealTPMPolicy : '',
      password: sealRequirePassword ? sealPassword : '',
      backend: sealBackend || undefined,
      storage_type: sealStorageType,
    };

    const { result, error } = await callBackendWithError<SealedBlobEntry>('SealService', 'SealData', req);

    if (result) {
      sealing = false;
      blobs = [result, ...blobs.filter(b => b.id !== result.id)];
      addNotification('success', `Data sealed as "${sealLabel}"`);
      resetSealForm();
      showSealDialog = false;
      await loadData(true);
      return;
    }

    addNotification('error', error ? `Failed to seal data: ${error}` : 'Failed to seal data', 0);
    // Sealed data can exist in spite of the error, so the list is read again.
    await loadData(true);
    sealing = false;
  }

  function askUnsealPassword(blob: SealedBlobEntry, reason: string): void {
    pendingUnsealId = blob.id;
    pendingUnsealLabel = blob.label;
    passwordUnsealReason = reason;
    unsealPassword = '';
    showPasswordUnsealDialog = true;
  }

  async function initiateUnseal(blob: SealedBlobEntry): Promise<void> {
    // A blob with only a password needs it. One with a TPM policy tries the
    // policy first; if the platform state changed, its password (when it
    // has one) still unseals it.
    if (blob.password_protected && !blob.tpm_policy) {
      askUnsealPassword(blob, 'This sealed data is password protected.');
      return;
    }
    const ok = await performUnseal(blob.id, blob.label, '', !blob.password_protected);
    if (!ok && blob.password_protected) {
      askUnsealPassword(blob, 'The TPM policy is not satisfied (the platform state changed). Its password still unseals it.');
    }
  }

  async function handlePasswordUnsealSubmit(): Promise<void> {
    if (!unsealPassword) {
      addNotification('error', 'Password is required');
      return;
    }
    showPasswordUnsealDialog = false;
    await performUnseal(pendingUnsealId, pendingUnsealLabel, unsealPassword);
  }

  /**
   * Decodes unsealed base64 as UTF-8. Bytes that are not UTF-8, such as text
   * sealed as Latin-1 by an older version, are shown one character per byte.
   */
  function decodeUnsealed(encoded: string): string {
    const binary = atob(encoded);
    const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      return binary;
    }
  }

  async function performUnseal(id: string, label: string, password: string, reportFailure = true): Promise<boolean> {
    unsealBlobId = id;
    unsealBlobLabel = label;
    unsealedData = '';
    unsealing = true;
    showUnsealDialog = true;

    const result = await callBackend<string>('SealService', 'UnsealData', id, password);
    unsealing = false;

    if (result) {
      try {
        unsealedData = decodeUnsealed(result);
      } catch {
        unsealedData = result;
      }
      if (unsealTimer) clearTimeout(unsealTimer);
      unsealTimer = setTimeout(() => {
        unsealedData = '';
        showUnsealDialog = false;
        callBackendVoid('ClipboardService', 'ClearClipboard');
        addNotification('info', 'Unsealed data cleared for security');
      }, clipboardTimeout * 1000);
      return true;
    }
    if (reportFailure) {
      addNotification('error', `Failed to unseal "${label}"`);
    }
    showUnsealDialog = false;
    return false;
  }

  function handleCloseUnseal(): void {
    showUnsealDialog = false;
    unsealedData = '';
    if (unsealTimer) {
      clearTimeout(unsealTimer);
      unsealTimer = null;
    }
    callBackendVoid('ClipboardService', 'ClearClipboard');
  }

  async function handleDelete(): Promise<void> {
    if (deleting) return;
    const id = deleteBlobId;
    const label = deleteBlobLabel;
    showDeleteConfirm = false;
    if (await deleteBlobs([{ id, label }]) > 0) {
      addNotification('info', `Sealed blob "${label}" deleted`);
    }
    // The blob may have been selected as well.
    selectedBlobIds = new Set([...selectedBlobIds].filter(selected => selected !== id));
  }

  function confirmDelete(id: string, label: string): void {
    deleteBlobId = id;
    deleteBlobLabel = label;
    showDeleteConfirm = true;
  }

  async function copyToClipboard(text: string): Promise<void> {
    if (isWailsAvailable()) {
      const ok = await callBackendVoid('ClipboardService', 'CopyWithClear', text);
      if (ok) {
        addNotification('success', `Copied to clipboard (auto-clears in ${clipboardTimeout}s)`);
        return;
      }
    }
    // Fallback to browser clipboard API when Wails is unavailable
    try {
      await navigator.clipboard.writeText(text);
      addNotification('success', 'Copied to clipboard');
    } catch {
      addNotification('error', 'Failed to copy');
    }
  }

  function resetSealForm(): void {
    sealLabel = '';
    sealData = '';
    sealTPMPolicy = 'platform';
    sealRequirePassword = false;
    sealPassword = '';
    sealPasswordConfirm = '';
    sealBackend = availableSealers.length > 0 ? availableSealers[0].id : '';
    sealStorageType = 'disk';
  }

  function formatDate(iso: string): string {
    try {
      return new Date(iso).toLocaleDateString(undefined, {
        year: 'numeric', month: 'short', day: 'numeric',
        hour: '2-digit', minute: '2-digit',
      });
    } catch {
      return iso;
    }
  }

  function policyLabel(blob: SealedBlobEntry): string {
    if (!blob.tpm_policy) {
      return blob.password_protected ? 'Password' : '';
    }
    const name = blob.tpm_policy === 'platform' ? 'Platform' : blob.tpm_policy;
    return blob.password_protected ? `${name} or password` : name;
  }
</script>

<div class="seal-view">
  <GradientHeader title="Sealed Data" subtitle="Encrypted data storage" />

  <ViewToolbar>
    <div class="sealer-filter">
      <Icon path={mdiFilter} size={14} />
      <button
        class="filter-chip"
        class:active={selectedBackend === 'all'}
        on:click={() => { selectedBackend = 'all'; }}
      >All</button>
      {#each availableSealers as sealer}
        <button
          class="filter-chip"
          class:active={selectedBackend === sealer.id}
          on:click={() => { selectedBackend = sealer.id; }}
        >{sealer.label || sealer.id}</button>
      {/each}
    </div>
    <div class="toolbar-spacer"></div>
    <Button
      icon={mdiDelete}
      variant="outline"
      on:click={() => (showBulkDeleteConfirm = true)}
      disabled={selectedBlobIds.size === 0 || deleting}
    >Delete ({selectedBlobIds.size})</Button>
    <Button
      icon={mdiPlus}
      variant="primary"
      on:click={() => { resetSealForm(); showSealDialog = true; }}
      disabled={!canSeal || availableSealers.length === 0}
    >Seal New Data</Button>
  </ViewToolbar>

  <div class="content">
    {#if canSealError !== null && !loading}
      <Card variant="outlined">
        <div class="error-row" role="alert">
          <Icon path={mdiAlert} size={18} color="var(--color-error)" />
          <span class="text-body-medium error-message">Failed to check whether sealing is available: {canSealError}</span>
        </div>
      </Card>
    {:else if !canSeal && !loading}
      <Card variant="outlined">
        <div class="tpm-warning">
          <Icon path={mdiShieldOutline} size={24} />
          <div>
            {#if sealersError === null && failedSealers.length === 0 && availableSealers.length === 0}
              <p class="text-title-small">No Sealing Backends Available</p>
            {:else}
              <p class="text-title-small">Default Sealing Backend Not Available</p>
            {/if}
            <p class="text-body-small">Configure a backend in Management to enable seal/unseal operations.</p>
          </div>
        </div>
      </Card>
    {/if}

    {#if sealersError !== null && !loading}
      <Card variant="outlined">
        <div class="error-row" role="alert">
          <Icon path={mdiAlert} size={18} color="var(--color-error)" />
          <span class="text-body-medium error-message">Failed to load the sealing backends: {sealersError}</span>
        </div>
      </Card>
    {/if}

    {#if !loading}
      {#each failedSealers as sealer (sealer.id)}
        <Card variant="outlined">
          <div class="error-row" role="alert">
            <Icon path={mdiAlert} size={18} color="var(--color-error)" />
            <span class="text-body-medium error-message">Failed to check the sealing backend {sealer.label || sealer.id}: {sealer.error}</span>
          </div>
        </Card>
      {/each}
    {/if}

    {#if listError !== null && !loading}
      <Card variant="outlined">
        <div class="error-row" role="alert">
          <Icon path={mdiAlert} size={18} color="var(--color-error)" />
          <span class="text-body-medium error-message">Failed to load sealed data: {listError}</span>
          <Button variant="text" on:click={() => loadData()}>Try again</Button>
        </div>
      </Card>
    {:else if rows.length === 0 && !loading}
      <EmptyState
        icon={mdiLockOutline}
        title="No sealed data"
        description="Seal sensitive data for encrypted storage."
      />
    {:else if !loading}
      <DataTable
        columns={[
          { key: 'label', label: 'Label', sortable: true },
          { key: 'backend_id', label: 'Backend', width: '120px', sortable: true },
          { key: 'tpm_policy', label: 'Policy', width: '150px', sortable: true },
          { key: 'created_at', label: 'Created', width: '160px', sortable: true },
        ]}
        rows={filteredBlobs}
        rowKey="id"
        selectable={true}
        bind:selectedIds={selectedBlobIds}
        emptyIcon={mdiLockOutline}
        emptyTitle="No matching sealed data"
        emptyDescription="Try selecting a different backend filter."
        loading={loading}
        on:rowdblclick={(e) => initiateUnseal(e.detail.row)}
      >
        <svelte:fragment slot="cell" let:row let:column let:value>
          {#if column.key === 'label'}
            <div class="label-cell">
              <Icon path={mdiShieldCheckOutline} size={16} />
              <span class="text-body-medium">{value}</span>
            </div>
          {:else if column.key === 'backend_id'}
            <BackendBadge backend={value} compact />
          {:else if column.key === 'tpm_policy'}
            {#if policyLabel(row)}
              <span class="policy-badge">
                <Icon path={row.tpm_policy ? mdiShieldOutline : mdiLockOutline} size={14} />
                {policyLabel(row)}
              </span>
            {:else}
              <span class="text-body-small policy-none">None</span>
            {/if}
          {:else if column.key === 'created_at'}
            <span class="text-body-small">{formatDate(value)}</span>
          {:else}
            {value ?? ''}
          {/if}
        </svelte:fragment>
        <svelte:fragment slot="actions" let:row>
          <div class="action-buttons">
            <button class="action-btn" title="Unseal & Copy" on:click|stopPropagation={() => initiateUnseal(row)}>
              <Icon path={mdiContentCopy} size={18} />
            </button>
            <button class="action-btn action-btn-danger" title="Delete" on:click|stopPropagation={() => confirmDelete(row.id, row.label)} disabled={row.category === 'system'}>
              <Icon path={mdiDelete} size={18} />
            </button>
          </div>
        </svelte:fragment>
      </DataTable>
    {/if}
  </div>

  <!-- Seal Dialog -->
  <Modal bind:open={showSealDialog} title="Seal Data" maxWidth="520px">
    <div class="seal-form">
      <Input label="Label" placeholder="e.g. API Secret" bind:value={sealLabel} />
      <div class="form-field">
        <label class="text-label-large" for="seal-data">Data</label>
        <textarea
          id="seal-data"
          class="form-textarea"
          rows="4"
          placeholder="Enter sensitive data to seal..."
          bind:value={sealData}
        ></textarea>
      </div>

      <!-- Backend Selector -->
      {#if availableSealers.length > 0}
        <div class="form-field">
          <label class="text-label-large" for="seal-backend">Backend</label>
          <select id="seal-backend" class="form-select" bind:value={sealBackend}>
            {#each availableSealers as sealer}
              <option value={sealer.id}>{sealer.label || sealer.id}</option>
            {/each}
          </select>
        </div>
      {/if}

      <!-- Storage Location (only shown when TPM2 offers NV RAM option) -->
      {#if effectiveBackend === 'tpm2'}
        <div class="form-field">
          <span class="text-label-large">Storage Location</span>
          <div class="storage-options">
            <label class="storage-radio" class:storage-radio-selected={sealStorageType === 'disk'}>
              <input type="radio" name="storage-type" value="disk" bind:group={sealStorageType} class="storage-radio-input" />
              <div class="storage-radio-indicator">
                {#if sealStorageType === 'disk'}
                  <div class="storage-radio-dot"></div>
                {/if}
              </div>
              <div class="storage-radio-content">
                <span class="text-title-small">Disk</span>
                <span class="text-body-small storage-radio-desc">Store sealed blob on filesystem (barrier-encrypted)</span>
              </div>
            </label>
            <label class="storage-radio" class:storage-radio-selected={sealStorageType === 'nvram'}>
              <input type="radio" name="storage-type" value="nvram" bind:group={sealStorageType} class="storage-radio-input" />
              <div class="storage-radio-indicator">
                {#if sealStorageType === 'nvram'}
                  <div class="storage-radio-dot"></div>
                {/if}
              </div>
              <div class="storage-radio-content">
                <span class="text-title-small">NV RAM</span>
                <span class="text-body-small storage-radio-desc">Store sealed blob in TPM non-volatile memory</span>
              </div>
            </label>
          </div>
        </div>
      {/if}

      <!-- Protection Policy -->
      <div class="policy-section">
        <span class="text-title-small policy-heading">Protection Policy</span>
        <SealPolicyPicker
          backend={effectiveBackend}
          bind:tpmPolicy={sealTPMPolicy}
          bind:requirePassword={sealRequirePassword}
          bind:password={sealPassword}
          bind:passwordConfirm={sealPasswordConfirm}
        />
      </div>
    </div>
    <svelte:fragment slot="actions">
      <Button variant="text" on:click={() => (showSealDialog = false)} disabled={sealing}>Cancel</Button>
      <Button variant="primary" loading={sealing} on:click={handleSeal} disabled={!sealLabel.trim() || !sealData.trim()}>
        Seal
      </Button>
    </svelte:fragment>
  </Modal>

  <!-- Password Unseal Dialog -->
  <Modal bind:open={showPasswordUnsealDialog} title="Enter Password" maxWidth="400px">
    <div class="password-unseal-form">
      <p class="text-body-medium">
        {passwordUnsealReason} Enter the password to unseal "<strong>{pendingUnsealLabel}</strong>".
      </p>
      <Input
        label="Password"
        type="password"
        placeholder="Enter password"
        bind:value={unsealPassword}
      />
    </div>
    <svelte:fragment slot="actions">
      <Button variant="text" on:click={() => (showPasswordUnsealDialog = false)}>Cancel</Button>
      <Button variant="primary" on:click={handlePasswordUnsealSubmit} disabled={!unsealPassword}>
        Unseal
      </Button>
    </svelte:fragment>
  </Modal>

  <!-- Unseal Result Dialog -->
  <Modal bind:open={showUnsealDialog} title="Unsealed: {unsealBlobLabel}" maxWidth="500px">
    <div class="unseal-result">
      {#if unsealing}
        <p class="text-body-medium">Unsealing data...</p>
      {:else if unsealedData}
        <div class="unseal-data-box">
          <pre class="unseal-data-text">{unsealedData}</pre>
        </div>
        <p class="text-body-small unseal-warning">This data will auto-clear in {clipboardTimeout} seconds for security.</p>
      {:else}
        <p class="text-body-medium">No data available.</p>
      {/if}
    </div>
    <svelte:fragment slot="actions">
      {#if unsealedData}
        <Button variant="outline" size="sm" icon={mdiContentCopy} on:click={() => copyToClipboard(unsealedData)}>
          Copy
        </Button>
      {/if}
      <Button variant="text" on:click={handleCloseUnseal}>Close</Button>
    </svelte:fragment>
  </Modal>

  <!-- Delete Confirmation -->
  <Modal bind:open={showDeleteConfirm} title="Delete Sealed Data?" maxWidth="400px">
    <p class="text-body-medium">
      Are you sure you want to delete "<strong>{deleteBlobLabel}</strong>"? This action cannot be undone.
    </p>
    <svelte:fragment slot="actions">
      <Button variant="text" on:click={() => (showDeleteConfirm = false)}>Cancel</Button>
      <Button variant="danger" on:click={handleDelete} disabled={deleting}>Delete</Button>
    </svelte:fragment>
  </Modal>

  <!-- Bulk Delete Confirmation -->
  <Modal bind:open={showBulkDeleteConfirm} title="Delete Sealed Data?" maxWidth="400px">
    <p class="text-body-medium">
      Are you sure you want to delete the selected entries ({selectedBlobIds.size})? This action cannot be undone.
    </p>
    <svelte:fragment slot="actions">
      <Button variant="text" on:click={() => (showBulkDeleteConfirm = false)}>Cancel</Button>
      <Button
        variant="danger"
        on:click={handleBulkDelete}
        disabled={selectedBlobIds.size === 0 || deleting}
      >Delete</Button>
    </svelte:fragment>
  </Modal>
</div>

<style>
  .sealer-filter {
    display: flex;
    align-items: center;
    gap: 6px;
    color: var(--color-on-surface-variant);
  }
  .filter-chip {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--color-outline-variant);
    background: transparent;
    color: var(--color-on-surface-variant);
    font-size: 12px;
    font-family: var(--font-sans);
    cursor: pointer;
    transition: all var(--transition-fast);
    white-space: nowrap;
  }
  .filter-chip:hover {
    background-color: var(--color-surface-container);
    border-color: var(--color-outline);
  }
  .filter-chip.active {
    background-color: var(--color-secondary-container);
    color: var(--color-on-secondary-container);
    border-color: var(--color-secondary-container);
    font-weight: 500;
  }

  .seal-view {
    height: 100%;
    display: flex;
    flex-direction: column;
  }

  .content {
    flex: 1;
    padding: 24px 32px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }

  .tpm-warning {
    display: flex;
    align-items: flex-start;
    gap: 16px;
    padding: 8px;
    color: var(--color-on-surface-variant);
  }

  .tpm-warning p {
    margin: 0;
  }

  .tpm-warning p:first-child {
    color: var(--color-on-surface);
  }

  .error-row {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .error-message {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
    color: var(--color-error);
  }

  .label-cell {
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }

  .policy-badge {
    display: inline-flex;
    align-items: center;
    gap: 0.25rem;
    font-size: 0.75rem;
    color: var(--md-sys-color-on-surface-variant);
  }

  .policy-none {
    color: var(--md-sys-color-outline);
  }

  .action-buttons {
    display: flex;
    gap: 0.25rem;
  }

  .action-btn {
    background: none;
    border: none;
    cursor: pointer;
    padding: 0.375rem;
    border-radius: 8px;
    color: var(--md-sys-color-on-surface-variant);
    transition: all 0.1s ease;
    display: flex;
    align-items: center;
  }

  .action-btn:hover {
    background: var(--md-sys-color-surface-container-highest);
    color: var(--md-sys-color-primary);
  }

  .action-btn-danger:hover {
    color: var(--md-sys-color-error);
    background: var(--md-sys-color-error-container);
  }

  .action-btn:disabled {
    opacity: 0.38;
    cursor: not-allowed;
  }

  /* Seal Dialog */
  .seal-form {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .form-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .form-field label {
    color: var(--color-on-surface-variant);
  }

  .form-select {
    padding: 10px 12px;
    border: 1px solid var(--color-outline-variant);
    border-radius: var(--radius-sm);
    background: var(--color-surface);
    color: var(--color-on-surface);
    font-family: var(--font-sans);
    font-size: 13px;
    outline: none;
    transition: border-color var(--transition-fast);
    cursor: pointer;
    appearance: auto;
  }

  .form-select:focus {
    border-color: var(--color-primary);
  }

  .form-textarea {
    padding: 10px 12px;
    border: 1px solid var(--color-outline-variant);
    border-radius: var(--radius-sm);
    background: var(--color-surface);
    color: var(--color-on-surface);
    font-family: var(--font-mono, monospace);
    font-size: 13px;
    outline: none;
    resize: vertical;
    min-height: 80px;
    transition: border-color var(--transition-fast);
  }

  .form-textarea:focus {
    border-color: var(--color-primary);
  }

  /* Policy Section */
  .policy-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .policy-heading {
    color: var(--color-on-surface);
  }

  /* Password Unseal Dialog */
  .password-unseal-form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .password-unseal-form p {
    margin: 0;
    color: var(--color-on-surface-variant);
  }

  /* Unseal Dialog */
  .unseal-result {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .unseal-data-box {
    background: var(--color-surface-container-lowest);
    border: 1px solid var(--color-outline-variant);
    border-radius: var(--radius-sm);
    padding: 12px;
    max-height: 300px;
    overflow: auto;
  }

  .unseal-data-text {
    margin: 0;
    font-family: var(--font-mono, monospace);
    font-size: 13px;
    color: var(--color-on-surface);
    white-space: pre-wrap;
    word-break: break-all;
  }

  .unseal-warning {
    color: var(--color-security-warning);
    margin: 0;
    font-style: italic;
  }

  /* Storage Location (TPM2 disk vs NVRAM) */
  .storage-options {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }

  .storage-radio {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border: 1px solid var(--color-outline-variant);
    border-radius: 12px;
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .storage-radio:hover {
    background: var(--color-surface-variant);
  }

  .storage-radio-selected {
    border-color: var(--color-primary);
    background-color: var(--color-primary-95);
  }

  :global([data-theme="dark"]) .storage-radio-selected {
    background-color: var(--color-primary-container);
  }

  .storage-radio-input {
    position: absolute;
    opacity: 0;
    width: 0;
    height: 0;
  }

  .storage-radio-indicator {
    width: 18px;
    height: 18px;
    border-radius: 50%;
    border: 2px solid var(--color-outline);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 2px;
  }

  .storage-radio-selected .storage-radio-indicator {
    border-color: var(--color-primary);
  }

  .storage-radio-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--color-primary);
  }

  .storage-radio-content {
    display: flex;
    flex-direction: column;
    gap: 0.125rem;
  }

  .storage-radio-desc {
    color: var(--color-on-surface-variant);
  }

</style>
