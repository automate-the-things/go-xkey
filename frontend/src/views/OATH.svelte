<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import GradientHeader from '$lib/components/GradientHeader.svelte';
  import ViewToolbar from '$lib/components/ViewToolbar.svelte';
  import Button from '$lib/components/Button.svelte';
  import TOTPCard from '$lib/components/TOTPCard.svelte';
  import SearchBar from '$lib/components/SearchBar.svelte';
  import EmptyState from '$lib/components/EmptyState.svelte';
  import AddAccountDialog from '$lib/components/AddAccountDialog.svelte';
  import BackendSelector from '$lib/components/BackendSelector.svelte';
  import { mdiPlus, mdiNumeric, mdiDelete } from '$lib/utils/icons';
  import {
    oathState, oathAccounts, setAccounts, removeAccount,
    startOATHTimer, stopOATHTimer, oathNow, secondsLeft, isHOTP
  } from '$lib/stores/oath';
  import { addNotification } from '$lib/stores/notifications';
  import type { OATHAccount } from '$lib/stores/oath';
  import { isWailsAvailable, callBackend, callBackendVoidWithError, callBackendWithError } from '$lib/api/backend';
  import type { BackendOATHAccount, HOTPCode, TOTPCode } from '$lib/api/backend';

  let showAddDialog = false;
  let searchQuery = '';
  let selectedBackend = 'all';

  let codes: Record<string, string> = {};

  // The period that each code was made for, by account ID.
  const codePeriods: Record<string, number> = {};

  // The number of the newest code request, by account ID. An account that is
  // deleted and added again keeps its ID, so the period alone is not enough.
  const codeRequests: Record<string, number> = {};
  let lastRequest = 0;

  /** Renews the code of every TOTP account whose own period has ended. */
  async function renewCodes(accounts: OATHAccount[], now: number): Promise<void> {
    if (!isWailsAvailable()) return;
    await Promise.all(accounts.map(async (account) => {
      // Making an HOTP code raises the counter, so only the user asks for one.
      if (isHOTP(account)) return;
      const current = Math.floor(now / account.period);
      if (codePeriods[account.id] === current) return;
      codePeriods[account.id] = current;
      const request = ++lastRequest;
      codeRequests[account.id] = request;
      const result = await callBackend<TOTPCode>('OATHService', 'GenerateTOTP', account.id);
      // A newer request was made, or the account was deleted.
      if (codeRequests[account.id] !== request) return;
      codes = { ...codes, [account.id]: result ? result.code : '' };
    }));
  }

  $: filteredAccounts = selectedBackend === 'all'
    ? $oathAccounts
    : $oathAccounts.filter((a) => a.backendId === selectedBackend);

  // Where a new account is stored; empty means the default backend.
  $: targetBackend = selectedBackend === 'all' ? '' : selectedBackend;

  // Started before the first renewal, so that it sees the time of now.
  startOATHTimer();
  $: renewCodes($oathState.accounts, $oathNow);

  async function loadAccounts(): Promise<void> {
    if (!isWailsAvailable()) return;
    const accounts = await callBackend<BackendOATHAccount[]>('OATHService', 'ListAccounts');
    if (!accounts) return;
    setAccounts(accounts.map(a => ({
      id: a.id,
      issuer: a.issuer,
      accountName: a.account_name || a.name,
      algorithm: a.algorithm as OATHAccount['algorithm'],
      digits: a.digits as OATHAccount['digits'],
      period: a.period,
      type: a.type as OATHAccount['type'],
      currentCode: null,
      nextRotation: 0,
      backendId: a.backend_id,
      created: '',
      lastUsed: null,
    })));
  }

  onMount(loadAccounts);

  onDestroy(() => {
    stopOATHTimer();
  });

  function handleSearch(value: string): void {
    searchQuery = value;
    oathState.update((s) => ({ ...s, searchQuery: value }));
  }

  /** Copies the code, and answers whether that worked. */
  async function handleCopy(code: string): Promise<boolean> {
    try {
      // Without a clipboard this throws too.
      await navigator.clipboard.writeText(code);
      addNotification('success', 'Code copied to clipboard');
      return true;
    } catch {
      addNotification('error', 'Failed to copy code');
      return false;
    }
  }

  // The HOTP accounts whose next code is being made, by account ID.
  let busy: Record<string, boolean> = {};

  async function handleNextCode(accountId: string): Promise<void> {
    if (busy[accountId]) return;
    busy = { ...busy, [accountId]: true };
    const { result, error } = await callBackendWithError<HOTPCode>('OATHService', 'GenerateHOTP', accountId);
    busy = { ...busy, [accountId]: false };
    if (error) {
      addNotification('error', `Failed to generate code: ${error}`);
    } else if (result) {
      codes = { ...codes, [accountId]: result.code };
    }
  }

  async function handleDelete(accountId: string): Promise<void> {
    if (!isWailsAvailable()) return;
    const { ok, error } = await callBackendVoidWithError('OATHService', 'DeleteAccount', accountId);
    if (!ok) {
      addNotification('error', `Failed to delete account: ${error}`);
      return;
    }
    removeAccount(accountId);
    delete codePeriods[accountId];
    delete codeRequests[accountId];
    delete codes[accountId];
    codes = codes;
    addNotification('success', 'Account deleted');
  }

  async function handleAddAccount(data: { issuer: string; account: string; secret: string; digits: number; period: number }): Promise<void> {
    if (isWailsAvailable()) {
      const { error: addErr } = await callBackendWithError<BackendOATHAccount>(
        'OATHService', 'AddAccountManual', data.account, data.issuer, data.secret,
        data.digits, data.period, targetBackend
      );
      if (addErr) {
        addNotification('error', `Failed to add account: ${addErr}`);
        return;
      }
      await loadAccounts();
    }
    addNotification('success', `Account ${data.issuer} added`);
    showAddDialog = false;
  }
</script>

<div class="oath-view">
  <GradientHeader title="OATH Accounts" subtitle="TOTP and HOTP codes" />

  <div class="oath-content">
    <ViewToolbar>
      <SearchBar
        placeholder="Search accounts..."
        value={searchQuery}
        onChange={handleSearch}
      />
      <BackendSelector
        capability="oath"
        bind:selected={selectedBackend}
        data-testid="oath-backend-selector"
      />
      <div class="toolbar-spacer"></div>
      <Button variant="primary" size="sm" icon={mdiPlus} on:click={() => (showAddDialog = true)}>
        Add Account
      </Button>
    </ViewToolbar>

    {#if filteredAccounts.length > 0}
      <div class="oath-grid">
        {#each filteredAccounts as account (account.id)}
          <TOTPCard
            {account}
            code={codes[account.id] || ''}
            timeRemaining={secondsLeft(account.period, $oathNow)}
            period={account.period}
            busy={busy[account.id] ?? false}
            onNextCode={handleNextCode}
            onCopy={handleCopy}
            onDelete={handleDelete}
          />
        {/each}
      </div>
    {:else if searchQuery}
      <EmptyState
        icon={mdiNumeric}
        title="No matching accounts"
        description="No accounts match your search. Try a different search term."
      />
    {:else if selectedBackend !== 'all'}
      <EmptyState
        icon={mdiNumeric}
        title="No accounts on this backend"
        description="A new account is stored on the selected backend."
        actionLabel="Add Account"
        onAction={() => (showAddDialog = true)}
      />
    {:else}
      <EmptyState
        icon={mdiNumeric}
        title="No OATH Accounts"
        description="Add your first TOTP account to generate one-time codes for two-factor authentication."
        actionLabel="Add Account"
        onAction={() => (showAddDialog = true)}
      />
    {/if}
  </div>

  <AddAccountDialog
    bind:open={showAddDialog}
    backendId={targetBackend}
    onClose={() => (showAddDialog = false)}
    onAdd={handleAddAccount}
    onAccountAdded={loadAccounts}
  />
</div>

<style>
  .oath-view {
    height: 100%;
    display: flex;
    flex-direction: column;
  }

  .oath-content {
    flex: 1;
    overflow-y: auto;
    padding: 24px;
  }

  .oath-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
    gap: 16px;
  }
</style>
