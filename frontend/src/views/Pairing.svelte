<script lang="ts">
  import { onMount } from 'svelte';
  import GradientHeader from '$lib/components/GradientHeader.svelte';
  import ViewToolbar from '$lib/components/ViewToolbar.svelte';
  import Button from '$lib/components/Button.svelte';
  import SearchBar from '$lib/components/SearchBar.svelte';
  import DataTable from '$lib/components/DataTable.svelte';
  import type { Column } from '$lib/components/DataTable.svelte';
  import StatusBadge from '$lib/components/StatusBadge.svelte';
  import Icon from '$lib/components/Icon.svelte';
  import PairChooserDialog from '$lib/components/PairChooserDialog.svelte';
  import PairBLEDialog from '$lib/components/PairBLEDialog.svelte';
  import PairAgentDialog from '$lib/components/PairAgentDialog.svelte';
  import { mdiPlus, mdiLanConnect, mdiCellphone, mdiPuzzleOutline, mdiDotsVertical } from '$lib/utils/icons';
  import { clickOutside } from '$lib/actions/clickOutside';
  import { navigateTo, appState } from '$lib/stores/app';
  import { pairedDevices, deviceKey, replaceDevicesOfType, reconcileExtensionDevices, extensionChangeCount, updateDeviceConnection, updateDeviceAttestation, updateDeviceBackend, backendChangeCount, removeDevice } from '$lib/stores/pairing';
  import type { PairedDevice, DeviceAttestation, PairedDeviceType, BackendExtensionPairing } from '$lib/stores/pairing';
  import { addNotification } from '$lib/stores/notifications';
  import { isWailsAvailable, callBackend, callBackendVoid, callBackendVoidWithError, callBackendWithError } from '$lib/api/backend';
  import type { BackendPairedDevice } from '$lib/api/backend';
  import { formatRelativeTime } from '$lib/utils/format';

  let showChooserDialog = false;
  let showBLEDialog = false;
  let showAgentDialog = false;
  let searchQuery = '';
  let loading = false;
  let sortColumn = 'name';
  let sortDirection: 'asc' | 'desc' = 'asc';

  // Context menu state
  let openMenuKey: string | null = null;

  // Phones whose key backend change is still running, by device key.
  let backendPending: Record<string, boolean> = {};

  const columns: Column[] = [
    { key: 'name', label: 'Name', sortable: true },
    { key: 'type', label: 'Type', width: '120px', sortable: true },
    { key: 'status', label: 'Status', width: '120px', sortable: true },
    { key: 'last_seen', label: 'Last Seen', width: '160px', sortable: true },
    { key: 'backend', label: 'Key Backend', width: '120px' },
  ];

  const typeIcons: Record<string, string> = {
    phone: mdiCellphone,
    extension: mdiPuzzleOutline,
    agent: mdiLanConnect,
  };

  const typeLabels: Record<string, string> = {
    phone: 'Phone',
    extension: 'Extension',
    agent: 'Agent',
  };

  function getTypeIcon(value: unknown): string {
    return typeIcons[String(value)] || mdiLanConnect;
  }

  function getTypeLabel(value: unknown): string {
    return typeLabels[String(value)] || String(value);
  }

  // Map device data to table rows
  $: tableRows = $pairedDevices
    .filter((d) => {
      if (!searchQuery) return true;
      const q = searchQuery.toLowerCase();
      return d.name.toLowerCase().includes(q) || d.address.toLowerCase().includes(q) || typeLabels[d.type].toLowerCase().includes(q);
    })
    .map((d) => ({
      id: deviceKey(d),
      name: d.name,
      type: d.type,
      status: d.attestationStatus,
      last_seen: d.lastAttestation,
      _device: d,
    }))
    .sort((a, b) => {
      const key = sortColumn as keyof typeof a;
      const aVal = String(a[key] ?? '');
      const bVal = String(b[key] ?? '');
      const cmp = aVal.localeCompare(bVal);
      return sortDirection === 'asc' ? cmp : -cmp;
    });

  /**
   * Loads the paired phones from the phone service, the enrolled agents
   * from the agent service and the paired browser extensions from the
   * pairing service, which reads the pairing file the xkey CLI also writes.
   * Each list replaces only its own rows, and a failed read leaves them as
   * they were.
   */
  async function refreshDevices(): Promise<void> {
    await Promise.all([refreshPhones(), refreshAgents(), refreshExtensions()]);
  }

  /**
   * A failed read keeps the listed extensions and reports the error; a
   * successful empty list, or a missing pairing file, clears them. A pair or
   * unpair seen while the read was in flight is newer than its snapshot, so
   * the read is repeated, and the rows are left as the events made them if
   * pairings keep changing.
   */
  async function refreshExtensions(): Promise<void> {
    for (let attempt = 0; attempt < 3; attempt++) {
      const before = extensionChangeCount();
      const { result, error } = await callBackendWithError<BackendExtensionPairing[] | null>('PairingService', 'ListPairedExtensions');
      if (error !== undefined) {
        addNotification('error', `Failed to load paired extensions: ${error}`);
        return;
      }
      if (extensionChangeCount() === before) {
        reconcileExtensionDevices(result ?? []);
        return;
      }
    }
  }

  /**
   * A failed read keeps the last listed phones and reports the error; a
   * successful empty list clears them. A key backend change stored while the
   * read was in flight is newer than the list, so the list is read again.
   */
  async function refreshPhones(): Promise<void> {
    const before = backendChangeCount();
    const { result, error } = await callBackendWithError<BackendPairedDevice[] | null>('PhoneService', 'ListDevices');
    if (error !== undefined) {
      addNotification('error', `Failed to load paired devices: ${error}`);
      return;
    }
    if (backendChangeCount() !== before) return refreshPhones();
    const devices = result ?? [];
    replaceDevicesOfType('phone', devices.map((d) => ({
      name: d.name,
      address: d.address,
      paired: d.paired_at,
      securityLevel: d.security_level,
      attestationStatus: d.connected ? 'connected' : 'disconnected',
      lastAttestation: d.last_seen,
      isDefault: false,
      isBackend: d.is_backend || false,
      attestation: null,
      policy: null,
      type: 'phone',
    })));
  }

  /** One enrolled agent in AgentService.ListAgents. */
  interface BackendAgent {
    id: string;
    name: string;
    address: string;
    enrolled_at: string;
    last_seen: string;
    status: string;
    connected: boolean;
  }

  /**
   * Lists the enrolled agents, revoked ones excepted. A failed read keeps the
   * listed agents; the agent service is unavailable until the desktop has
   * an enrollment store, so the failure is logged, not reported.
   */
  async function refreshAgents(): Promise<void> {
    const { result, error } = await callBackendWithError<BackendAgent[] | null>('AgentService', 'ListAgents');
    if (error !== undefined) return;
    replaceDevicesOfType('agent', (result ?? [])
      .filter((a) => a.status !== 'revoked')
      .map((a) => ({
        name: a.name || a.id,
        address: a.address || a.id,
        agentId: a.id,
        paired: a.enrolled_at,
        securityLevel: 'mTLS',
        attestationStatus: a.connected ? 'connected' : 'disconnected',
        lastAttestation: a.last_seen || null,
        isDefault: false,
        isBackend: false,
        attestation: null,
        policy: null,
        type: 'agent',
      })));
  }

  onMount(async () => {
    if (isWailsAvailable()) {
      loading = true;
      await refreshDevices();
      loading = false;
    }
  });

  function handleSort(e: CustomEvent<{ column: string; direction: string }>): void {
    sortColumn = e.detail.column;
    sortDirection = e.detail.direction as 'asc' | 'desc';
  }

  function handleRowClick(e: CustomEvent<{ row: any }>): void {
    const row = e.detail.row;
    appState.update((s) => ({
      ...s,
      currentView: 'pairing-detail',
      modalProps: { deviceKey: row.id },
    }));
  }

  function toggleMenu(key: string, event: MouseEvent): void {
    event.stopPropagation();
    openMenuKey = openMenuKey === key ? null : key;
  }

  function closeMenu(): void {
    openMenuKey = null;
  }

  async function handleConnect(device: PairedDevice): Promise<void> {
    closeMenu();
    addNotification('info', `Connecting to ${device.name}...`);
    const ok = await callBackendVoid('PhoneService', 'Connect', device.name);
    if (ok) {
      updateDeviceConnection(device, true);
      addNotification('success', `Connected to ${device.name}`);
    } else {
      addNotification('error', `Failed to connect to ${device.name}`);
    }
  }

  async function handleDisconnect(device: PairedDevice): Promise<void> {
    closeMenu();
    const ok = await callBackendVoid('PhoneService', 'Disconnect', device.name);
    if (ok) {
      updateDeviceConnection(device, false);
      addNotification('info', `Disconnected from ${device.name}`);
    } else {
      addNotification('error', `Failed to disconnect from ${device.name}`);
    }
  }

  /**
   * Makes a phone a key backend, or takes that back. The switch shows the
   * stored value, so the row changes only after the service saved it. The
   * service finds the phone by its name, so a name that two phones share is
   * refused: the change could reach the other phone.
   */
  async function handleBackendToggle(device: PairedDevice): Promise<void> {
    const key = deviceKey(device);
    if (backendPending[key]) return;
    if ($pairedDevices.filter((d) => d.type === 'phone' && d.name === device.name).length > 1) {
      addNotification('error', `Failed to change the key backend setting: more than one paired phone is named ${device.name}`);
      return;
    }
    const enabled = !device.isBackend;
    backendPending = { ...backendPending, [key]: true };
    const { ok, error } = await callBackendVoidWithError('PhoneService', 'SetDeviceAsBackend', device.name, enabled);
    if (ok) {
      updateDeviceBackend(device, enabled);
      addNotification('success', enabled ? `${device.name} is now a key backend` : `${device.name} is no longer a key backend`);
    } else {
      addNotification('error', `Failed to change the key backend setting of ${device.name}: ${error}`);
    }
    backendPending = { ...backendPending, [key]: false };
  }

  async function handleAttest(device: PairedDevice): Promise<void> {
    closeMenu();
    addNotification('info', `Requesting attestation from ${device.name}...`);
    try {
      const result = await callBackend<DeviceAttestation>('PhoneService', 'AttestDevice', device.name);
      if (result) {
        updateDeviceAttestation(device, result);
        if (result.verified) {
          addNotification('success', `Attestation verified for ${device.name}`);
        } else {
          addNotification('warning', `Attestation completed but unverified: ${result.error_message || 'chain verification failed'}`);
        }
      } else {
        addNotification('error', `Attestation failed for ${device.name}`);
      }
    } catch (err) {
      addNotification('error', `Attestation failed: ${err}`);
    }
  }

  function handleDetails(device: PairedDevice): void {
    closeMenu();
    appState.update((s) => ({
      ...s,
      currentView: 'pairing-detail',
      modalProps: { deviceKey: deviceKey(device) },
    }));
  }

  /**
   * Unpairs a browser extension through the pairing service by its origin,
   * an enrolled agent through the agent service by its id (which revokes
   * its certificate), and a phone through the phone service by its name.
   */
  async function handleUnpair(device: PairedDevice): Promise<void> {
    closeMenu();
    const ok = device.type === 'extension'
      ? await callBackendVoid('PairingService', 'Unpair', device.address)
      : device.type === 'agent'
        ? await callBackendVoid('AgentService', 'RemoveAgent', device.agentId ?? '')
        : await callBackendVoid('PhoneService', 'Unpair', device.name);
    if (ok) {
      removeDevice(device);
      addNotification('info', `${device.name} unpaired`);
    } else {
      addNotification('error', `Failed to unpair ${device.name}`);
    }
  }

  // Chooser dialog handlers
  function openChooser(): void {
    showChooserDialog = true;
  }

  function handleChooseBLE(): void {
    showChooserDialog = false;
    showBLEDialog = true;
  }

  function handleChooseAgent(): void {
    showChooserDialog = false;
    showAgentDialog = true;
  }

  async function handleBLEPair(_address: string): Promise<void> {
    showBLEDialog = false;
    addNotification('success', 'Device paired successfully');
    if (isWailsAvailable()) {
      await refreshDevices();
    }
  }

  async function handleAgentPair(_address: string): Promise<void> {
    showAgentDialog = false;
    addNotification('success', 'Agent paired successfully');
    if (isWailsAvailable()) {
      await refreshDevices();
    }
  }
</script>

<svelte:window on:keydown={(e) => { if (e.key === 'Escape') closeMenu(); }} />

<div class="pairing-view">
  <GradientHeader title="Pairing" subtitle="Manage paired devices, extensions, and remote agents" />

  <ViewToolbar>
    <SearchBar
      placeholder="Search paired devices..."
      bind:value={searchQuery}
      onChange={(v) => (searchQuery = v)}
    />
    <span class="text-body-small device-count">{tableRows.length} paired</span>
    <div class="toolbar-spacer"></div>
    <Button variant="primary" size="sm" icon={mdiPlus} on:click={openChooser}>
      Pair
    </Button>
  </ViewToolbar>

  <div class="pairing-content">
    <DataTable
      {columns}
      rows={tableRows}
      rowKey="id"
      {sortColumn}
      {sortDirection}
      {loading}
      emptyIcon={mdiLanConnect}
      emptyTitle="No Paired Devices"
      emptyDescription="Pair a BLE phone, browser extension, or remote xKey agent to get started."
      on:sort={handleSort}
      on:rowclick={handleRowClick}
    >
      <svelte:fragment slot="cell" let:row let:column let:value>
        {#if column.key === 'type'}
          <span class="type-badge type-{value}">
            <Icon path={getTypeIcon(value)} size={14} />
            {getTypeLabel(value)}
          </span>
        {:else if column.key === 'status'}
          <StatusBadge
            status={value === 'connected' ? 'connected' : value === 'paired' ? 'paired' : value === 'verified' ? 'verified' : value === 'unverified' ? 'unverified' : 'disconnected'}
          />
        {:else if column.key === 'last_seen'}
          <span class="text-body-small last-seen">
            {value ? formatRelativeTime(value) : 'Never'}
          </span>
        {:else if column.key === 'backend'}
          {#if row.type === 'phone'}
            <button
              class="backend-switch"
              class:backend-on={row._device.isBackend}
              role="switch"
              aria-checked={row._device.isBackend}
              aria-label="Use {row.name} as a key backend"
              disabled={backendPending[row.id] ?? false}
              on:click|stopPropagation={() => handleBackendToggle(row._device)}
            >
              <span class="backend-thumb"></span>
            </button>
          {/if}
        {:else}
          {value ?? ''}
        {/if}
      </svelte:fragment>

      <svelte:fragment slot="actions" let:row>
        <div class="row-actions" use:clickOutside on:clickoutside={() => { if (openMenuKey === row.id) openMenuKey = null; }}>
          <button class="kebab-btn" on:click|stopPropagation={(e) => toggleMenu(row.id, e)} aria-label="Actions">
            <Icon path={mdiDotsVertical} size={18} />
          </button>
          {#if openMenuKey === row.id}
            <div class="context-menu" on:click|stopPropagation on:keydown|stopPropagation role="menu" tabindex="0">
              <!-- Connect, Disconnect, Attest and the phone Unpair act
                   through the phone service, which knows phones only. -->
              {#if row.type === 'phone'}
                {#if row.status !== 'connected'}
                  <button class="menu-item" on:click={() => handleConnect(row._device)}>Connect</button>
                {:else}
                  <button class="menu-item" on:click={() => handleDisconnect(row._device)}>Disconnect</button>
                {/if}
                <button class="menu-item" on:click={() => handleAttest(row._device)}>Attest</button>
              {/if}
              <button class="menu-item" on:click={() => handleDetails(row._device)}>Details</button>
              <div class="menu-divider"></div>
              <button class="menu-item menu-danger" on:click={() => handleUnpair(row._device)}>Unpair</button>
            </div>
          {/if}
        </div>
      </svelte:fragment>
    </DataTable>
  </div>

  <PairChooserDialog
    bind:open={showChooserDialog}
    onClose={() => (showChooserDialog = false)}
    onChooseBLE={handleChooseBLE}
    onChooseAgent={handleChooseAgent}
  />

  <PairBLEDialog
    bind:open={showBLEDialog}
    onClose={() => (showBLEDialog = false)}
    onPair={handleBLEPair}
  />

  <PairAgentDialog
    bind:open={showAgentDialog}
    onClose={() => (showAgentDialog = false)}
    onPair={handleAgentPair}
  />
</div>

<style>
  .pairing-view {
    height: 100%;
    display: flex;
    flex-direction: column;
  }

  .pairing-content {
    flex: 1;
    overflow-y: auto;
    padding: 24px;
  }

  .device-count {
    color: var(--color-on-surface-variant);
    white-space: nowrap;
    flex-shrink: 0;
  }

  /* Type badges */
  .type-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    border-radius: var(--radius-full);
    font-size: 0.8rem;
    font-weight: 500;
    white-space: nowrap;
  }

  .type-phone {
    background-color: var(--color-primary-95);
    color: var(--color-primary);
  }
  :global([data-theme="dark"]) .type-phone {
    background-color: var(--color-primary-container);
    color: var(--color-on-primary-container);
  }

  .type-extension {
    background-color: var(--color-secondary-container);
    color: var(--color-on-secondary-container);
  }

  .type-agent {
    background-color: var(--color-tertiary-container);
    color: var(--color-on-tertiary-container);
  }

  .last-seen {
    color: var(--color-on-surface-variant);
  }

  /* Key backend switch: unlike Toggle, it shows only the stored value */
  .backend-switch {
    position: relative;
    display: block;
    width: 40px;
    height: 24px;
    padding: 0;
    border: 2px solid var(--color-outline);
    border-radius: var(--radius-full);
    background-color: var(--color-surface-variant);
    cursor: pointer;
    transition: background-color var(--transition-fast);
  }

  .backend-switch:disabled {
    opacity: 0.38;
    cursor: not-allowed;
  }

  .backend-thumb {
    position: absolute;
    top: 3px;
    left: 3px;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    background-color: var(--color-outline);
    transition: transform var(--transition-fast);
  }

  .backend-on {
    background-color: var(--color-primary);
    border-color: var(--color-primary);
  }

  .backend-on .backend-thumb {
    transform: translateX(16px);
    background-color: var(--color-on-primary);
  }

  /* Context menu */
  .row-actions {
    position: relative;
    display: inline-flex;
  }

  .kebab-btn {
    width: 32px;
    height: 32px;
    border: none;
    border-radius: 50%;
    background: transparent;
    color: var(--color-on-surface-variant);
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background-color var(--transition-fast);
  }

  .kebab-btn:hover {
    background-color: var(--color-surface-container);
  }

  .context-menu {
    position: absolute;
    right: 0;
    top: 100%;
    z-index: 100;
    min-width: 160px;
    background: var(--color-surface-container-lowest);
    border: 1px solid var(--color-outline-variant);
    border-radius: var(--radius-md);
    box-shadow: var(--elevation-2);
    padding: 4px 0;
  }

  .menu-item {
    display: block;
    width: 100%;
    padding: 8px 16px;
    border: none;
    background: transparent;
    color: var(--color-on-surface);
    cursor: pointer;
    font-family: var(--font-sans);
    font-size: 0.875rem;
    text-align: left;
    transition: background-color var(--transition-fast);
  }

  .menu-item:hover {
    background-color: var(--color-surface-container);
  }

  .menu-danger {
    color: var(--color-error);
  }

  .menu-divider {
    height: 1px;
    background: var(--color-outline-variant);
    margin: 4px 0;
  }
</style>
