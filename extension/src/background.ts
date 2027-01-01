// xKey AutoFill Extension - Background Service Worker
//
// This service worker manages the native messaging connection to the xKey
// desktop application. All credential operations route through here.
//
// Lifecycle:
//   1. Content script or popup sends an ExtensionMessage.
//   2. Service worker connects to native host if not already connected.
//   3. Request is encrypted and sent over the native messaging port.
//   4. Encrypted response is decrypted and returned to the caller.
//   5. Session times out after inactivity (default 5 minutes).
//
// Phase 8 additions:
//   - Ed25519 identity binding in handshake (extension pairing protocol).
//   - Challenge-response authentication for credential fills.
//   - Pairing flow when native host requires extension registration.

import { SessionCrypto } from './crypto.js';
import { ExtensionIdentity } from './identity.js';
import { buildVaultUnlockRequest, senderOrigin, VAULT_REQUEST_TIMEOUT_MS, vaultUnlockResult } from './vaultBridge.js';

// ---------------------------------------------------------------------------
// Inline types (background runs as ES module, but we keep it self-contained
// to avoid bundling complexity)
// ---------------------------------------------------------------------------

const NATIVE_HOST_NAME = 'com.automatethethings.xkey';

interface NativeRequest {
  type: string;
  autofill: {
    action: string;
    domain?: string;
    id?: string;
    challenge?: string;
    username?: string;
    password?: string;
    title?: string;
  };
}

interface NativeResponse {
  status: string;
  error?: string;
  autofill?: {
    saved?: boolean;
    updated?: boolean;
    exists?: boolean;
    password_differs?: boolean;
    existing_id?: string;
    credentials?: Array<{
      id: string;
      title: string;
      username: string;
      url: string;
      has_totp: boolean;
      totp_id?: string;
    }>;
    fill?: {
      username: string;
      password: string;
      assertion?: {
        auth_data: string;
        signature: string;
        credential_id: string;
        public_key?: string;
      };
    };
    totp?: {
      code: string;
      time_left: number;
      period: number;
      account_id: string;
      issuer: string;
    };
    status?: {
      available: boolean;
      app_locked: boolean;
      fill_mode: string;
      extension_enabled: boolean;
    };
    policy?: {
      fill_mode: string;
      totp_policy: string;
      session_timeout_sec: number;
      require_authentication: boolean;
      allowed_domains: string[];
      blocked_domains: string[];
      max_fills_per_minute: number;
      audit_enabled: boolean;
    };
  };
}

interface EncryptedMessage {
  type: 'encrypted';
  nonce: number;
  ciphertext: string;
}

interface HandshakeMessage {
  type: 'handshake';
  pubkey: string;
  identity_key?: string;
  identity_sig?: string;
  origin?: string;
}

interface HandshakeOKMessage {
  type: 'handshake_ok';
  pubkey: string;
}

interface HandshakePairMessage {
  type: 'handshake_pair';
  pubkey: string;
  pairing_required: true;
}

interface PairingConfirmMessage {
  type: 'pairing_confirm';
  code: string;
  identity_key: string;
}

interface PairingResultMessage {
  type: 'pairing_ok' | 'pairing_failed';
  error?: string;
}

// ---------------------------------------------------------------------------
// Base64 helpers (duplicated here to keep background self-contained)
// ---------------------------------------------------------------------------

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

let sessionCrypto: SessionCrypto | null = null;
let port: chrome.runtime.Port | null = null;
let connected = false;
/** The session that is being opened, shared by everyone who needs one. */
let connecting: Promise<void> | null = null;
let sessionTimer: ReturnType<typeof setTimeout> | null = null;
let sessionTimeoutSec = 300; // 5 minutes, 0 = no timeout

/** Whether the native host requires pairing before the session can proceed. */
let pairingRequired = false;

/**
 * Set during pairing: the native host's public key for ECDH completion
 * after pairing succeeds.
 */
let pairingPeerPubKey: string | null = null;

// Pending request tracking: each sendRequest call registers a resolver
// that gets invoked when the next native message arrives.
let pendingResolve: ((msg: unknown) => void) | null = null;
let pendingReject: ((err: Error) => void) | null = null;

/** Settles when the last queued request is done; see sendRequest. */
let lastRequest: Promise<unknown> = Promise.resolve();

// ---------------------------------------------------------------------------
// Tab domain history for SSO/redirect handling
// ---------------------------------------------------------------------------

/** Track domain navigation history per tab (handles SSO redirects like Okta). */
const tabDomainHistory: Map<number, string[]> = new Map();
const MAX_TAB_HISTORY = 5;

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (!changeInfo.url) return;
  try {
    const host = new URL(changeInfo.url).hostname;
    if (!host) return;
    const history = tabDomainHistory.get(tabId) || [];
    // Only add if different from the last entry (avoid duplicates for same-domain navigations).
    if (history[history.length - 1] !== host) {
      history.push(host);
      if (history.length > MAX_TAB_HISTORY) history.shift();
      tabDomainHistory.set(tabId, history);
    }
  } catch {
    // Ignore invalid URLs (chrome://, about:, etc.).
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabDomainHistory.delete(tabId);
});

// ---------------------------------------------------------------------------
// Pending save and update offers
// ---------------------------------------------------------------------------

/** How long an offer waits for its answer, over all the pages that show it. */
const OFFER_LIFETIME_MS = 60_000;

/**
 * A submitted login that the user may want to save. The form post can load a
 * new page before the user answers, so the offer is kept here for the tab. It
 * is held in memory only and never goes to extension storage.
 */
interface PendingOffer {
  id: string;
  tabId: number;
  origin: string;
  domain: string;
  username: string;
  password: string;
  title: string;
  /** The stored login to update; without one the offer is a save. */
  existingID?: string;
  /** Settles when xKey has compared the login. */
  checked: Promise<void>;
  /** True while the offer waits for the user's answer. */
  open: boolean;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
}

const pendingOffers: Map<number, PendingOffer> = new Map();

function dropOffer(offer: PendingOffer | undefined): void {
  if (!offer) return;
  clearTimeout(offer.timer);
  if (pendingOffers.get(offer.tabId) === offer) {
    pendingOffers.delete(offer.tabId);
  }
}

/** The origin of a page, or null for a frame or a page without one. */
function pageOrigin(sender: chrome.runtime.MessageSender): string | null {
  try {
    return senderOrigin(sender);
  } catch {
    return null;
  }
}

/** The offer for the page that asks. A page of another site ends the offer. */
function offerFor(sender: chrome.runtime.MessageSender): PendingOffer | undefined {
  const offer = sender.tab?.id == null ? undefined : pendingOffers.get(sender.tab.id);
  if (offer && offer.origin !== pageOrigin(sender)) {
    dropOffer(offer);
    return undefined;
  }
  return offer;
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  const offer = pendingOffers.get(tabId);
  if (!offer || !changeInfo.url) return;
  if (pageOrigin({ frameId: 0, url: changeInfo.url }) !== offer.origin) {
    dropOffer(offer);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => dropOffer(pendingOffers.get(tabId)));

/**
 * Check a submitted login, and keep it for the tab until the user answers.
 * It is kept from the start: the page can be gone before the check is done.
 */
async function checkAndKeepOffer(
  message: CheckCredentialMessage,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  const check = handleMessage(message, sender);
  const tabId = sender.tab?.id;
  const origin = pageOrigin(sender);
  if (tabId == null || !origin) return check;

  dropOffer(pendingOffers.get(tabId));
  const offer: PendingOffer = {
    id: crypto.randomUUID(),
    tabId,
    origin,
    domain: message.domain,
    username: message.username,
    password: message.password,
    title: sender.tab?.title || message.domain,
    checked: check.then(() => undefined),
    open: false,
    expiresAt: Date.now() + OFFER_LIFETIME_MS,
    timer: setTimeout(() => dropOffer(offer), OFFER_LIFETIME_MS),
  };
  pendingOffers.set(tabId, offer);

  const result = (await check) as {
    type: string; exists?: boolean; password_differs?: boolean; existing_id?: string;
  };
  const differs = result.password_differs === true && !!result.existing_id;
  if (result.type !== 'check_result' || (result.exists && !differs)) {
    dropOffer(offer);
    return result;
  }
  offer.existingID = result.exists ? result.existing_id : undefined;
  offer.open = true;
  return { ...result, offer_id: offer.id };
}

/** Tell a new page which offer waits for it. The password stays here. */
async function describeOffer(sender: chrome.runtime.MessageSender): Promise<unknown> {
  await offerFor(sender)?.checked;
  // The tab may have moved on during the check.
  const offer = offerFor(sender);
  if (!offer?.open) return { type: 'pending_offer' };
  return {
    type: 'pending_offer',
    offer: {
      id: offer.id,
      domain: offer.domain,
      username: offer.username,
      existing_id: offer.existingID,
      expires_in_ms: offer.expiresAt - Date.now(),
    },
  };
}

/** Save or update the login of an offer that the user accepted. */
async function acceptOffer(offerID: string, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const offer = offerFor(sender);
  if (!offer?.open || offer.id !== offerID) {
    return { type: 'error', message: 'The offer has ended' };
  }
  offer.open = false;
  const { domain, username, password, title, existingID } = offer;
  const result = (await handleMessage(
    existingID
      ? { type: 'update_credential', id: existingID, domain, username, password }
      : { type: 'save_credential', domain, username, password, title },
    sender,
  )) as { password_differs?: boolean; existing_id?: string };
  if (!existingID && result.password_differs && result.existing_id) {
    // The login was stored since the check, so the page asks once more.
    offer.existingID = result.existing_id;
    offer.open = true;
  } else {
    dropOffer(offer);
  }
  return result;
}

// ---------------------------------------------------------------------------
// Connection management
// ---------------------------------------------------------------------------

/**
 * Make sure there is a session with the native host. Callers at the same time
 * share one attempt, so none of them closes the connection of another.
 */
async function connect(): Promise<void> {
  if (!connecting) {
    if (connected && port && sessionCrypto?.ready) {
      return;
    }
    connecting = openSession().finally(() => {
      connecting = null;
    });
  }
  return connecting;
}

/**
 * Connect to the native messaging host and perform X25519 ECDH handshake
 * with Ed25519 identity binding.
 */
async function openSession(): Promise<void> {
  // Clean up any prior state.
  disconnect();

  // 1. Open native messaging port.
  port = chrome.runtime.connectNative(NATIVE_HOST_NAME);

  // 2. Generate ephemeral X25519 keypair.
  sessionCrypto = await SessionCrypto.create();

  // 3. Get Ed25519 identity for binding.
  let identityKey: string | undefined;
  let identitySig: string | undefined;
  let origin: string | undefined;

  try {
    const identity = await ExtensionIdentity.getOrCreate();
    origin = chrome.runtime.getURL('');

    // Get the ephemeral public key as raw bytes for signing.
    const ephemeralPubKeyBase64 = sessionCrypto.getPublicKeyBase64();
    const ephemeralPubKeyBinary = atob(ephemeralPubKeyBase64);
    const ephemeralPubKeyBytes = new Uint8Array(ephemeralPubKeyBinary.length);
    for (let i = 0; i < ephemeralPubKeyBinary.length; i++) {
      ephemeralPubKeyBytes[i] = ephemeralPubKeyBinary.charCodeAt(i);
    }

    // Sign the handshake binding.
    const sig = await ExtensionIdentity.signHandshake(ephemeralPubKeyBytes, origin);

    identityKey = toBase64(identity.publicKey);
    identitySig = toBase64(sig);
  } catch (err) {
    // Ed25519 not supported or identity creation failed.
    // Proceed without identity binding (host may reject or require pairing).
    console.warn('[xKey] Ed25519 identity unavailable:', err);
  }

  // 4. Perform handshake with identity fields.
  const handshakeResult = await performHandshake(
    port,
    sessionCrypto,
    identityKey,
    identitySig,
    origin,
  );

  if (handshakeResult === 'pairing_required') {
    // Pairing is needed. The session is not yet ready.
    // The popup will be notified and will collect the pairing code.
    // NOTE: Do NOT register onDisconnect here — submitPairingCode()
    // registers it after ECDH completes. Registering it here caused
    // double-handler issues where the first handler could fire during
    // async gaps in the pairing flow, corrupting session state.
    return;
  }

  if (!handshakeResult) {
    disconnect();
    throw new Error('Native host handshake failed');
  }

  // 5. Wire up disconnect handler.
  wireDisconnectHandler();

  connected = true;
  resetSessionTimer();

  // Fetch policy to update session timeout. This goes past the queue: the
  // request at its head may be the one that waits for this session.
  try {
    const policyResp = await exchange({
      type: 'autofill',
      autofill: { action: 'policy' },
    });
    if (policyResp.autofill?.policy) {
      const timeout = policyResp.autofill.policy.session_timeout_sec;
      if (typeof timeout === 'number' && timeout >= 0) {
        sessionTimeoutSec = timeout;
        resetSessionTimer();
      }
    }
  } catch {
    // Policy fetch is best-effort; proceed with defaults.
  }
}

/**
 * Perform X25519 ECDH handshake with the native host, including
 * Ed25519 identity binding fields.
 *
 * Protocol:
 *   Extension -> Host: { type: "handshake", pubkey, identity_key?, identity_sig?, origin? }
 *   Host -> Extension: { type: "handshake_ok", pubkey }
 *                  OR: { type: "handshake_pair", pubkey, pairing_required: true }
 *
 * Returns true if handshake succeeded, 'pairing_required' if pairing is needed,
 * or false if handshake failed.
 */
function performHandshake(
  nativePort: chrome.runtime.Port,
  cryptoSession: SessionCrypto,
  identityKey?: string,
  identitySig?: string,
  origin?: string,
): Promise<boolean | 'pairing_required'> {
  return new Promise<boolean | 'pairing_required'>((resolve) => {
    const timeout = setTimeout(() => {
      nativePort.onMessage.removeListener(handler);
      resolve(false);
    }, 5000);

    const handler = async (msg: unknown) => {
      clearTimeout(timeout);
      nativePort.onMessage.removeListener(handler);

      const response = msg as { type: string; pubkey?: string; pairing_required?: boolean };

      // Handle pairing_required response.
      if (response.type === 'handshake_pair' && response.pairing_required && response.pubkey) {
        pairingRequired = true;
        pairingPeerPubKey = response.pubkey;
        console.log('[xKey] Pairing required by native host');
        resolve('pairing_required');
        return;
      }

      // Handle normal handshake_ok response.
      if (response.type !== 'handshake_ok' || !response.pubkey) {
        resolve(false);
        return;
      }

      try {
        await cryptoSession.completeHandshake(response.pubkey);
        resolve(true);
      } catch (err) {
        console.error('[xKey] Handshake ECDH failed:', err);
        resolve(false);
      }
    };

    nativePort.onMessage.addListener(handler);

    // Send our public key with identity binding.
    const hsMsg: HandshakeMessage = {
      type: 'handshake',
      pubkey: cryptoSession.getPublicKeyBase64(),
    };
    if (identityKey) {
      hsMsg.identity_key = identityKey;
    }
    if (identitySig) {
      hsMsg.identity_sig = identitySig;
    }
    if (origin) {
      hsMsg.origin = origin;
    }
    nativePort.postMessage(hsMsg);
  });
}

/**
 * Submit a pairing code to the native host. Called when the popup
 * sends a 'pairing_submit' message.
 *
 * On success, completes the ECDH handshake with the stored peer pubkey
 * and transitions to the connected state.
 */
async function submitPairingCode(code: string): Promise<{ success: boolean; error?: string }> {
  if (!pairingRequired || !port || !sessionCrypto || !pairingPeerPubKey) {
    return { success: false, error: 'No pairing session in progress' };
  }

  // Get identity key for the pairing confirmation.
  let identityKeyBase64: string;
  try {
    const identity = await ExtensionIdentity.getOrCreate();
    identityKeyBase64 = toBase64(identity.publicKey);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return { success: false, error: `Identity unavailable: ${errMsg}` };
  }

  // Send pairing confirmation to native host.
  const confirmMsg: PairingConfirmMessage = {
    type: 'pairing_confirm',
    code,
    identity_key: identityKeyBase64,
  };

  return new Promise<{ success: boolean; error?: string }>((resolve) => {
    const timeout = setTimeout(() => {
      port?.onMessage.removeListener(handler);
      disconnect();
      resolve({ success: false, error: 'Pairing response timeout' });
    }, 10000);

    const handler = async (msg: unknown) => {
      clearTimeout(timeout);
      port?.onMessage.removeListener(handler);

      const result = msg as PairingResultMessage;

      if (result.type === 'pairing_ok') {
        // Complete the ECDH handshake with the stored peer pubkey.
        try {
          await sessionCrypto!.completeHandshake(pairingPeerPubKey!);
          pairingRequired = false;
          pairingPeerPubKey = null;
          connected = true;
          resetSessionTimer();

          // Wire up disconnect handler now that we are connected.
          wireDisconnectHandler();

          // Fetch policy.
          try {
            const policyResp = await sendRequest({
              type: 'autofill',
              autofill: { action: 'policy' },
            });
            if (policyResp.autofill?.policy) {
              const t = policyResp.autofill.policy.session_timeout_sec;
              if (typeof t === 'number' && t >= 0) {
                sessionTimeoutSec = t;
                resetSessionTimer();
              }
            }
          } catch {
            // Best-effort.
          }

          resolve({ success: true });
        } catch (err) {
          disconnect();
          const errMsg = err instanceof Error ? err.message : String(err);
          resolve({ success: false, error: `ECDH failed after pairing: ${errMsg}` });
        }
      } else if (result.type === 'pairing_failed') {
        disconnect();
        resolve({ success: false, error: result.error || 'Pairing rejected' });
      } else {
        disconnect();
        resolve({ success: false, error: 'Unexpected pairing response' });
      }
    };

    port!.onMessage.addListener(handler);
    port!.postMessage(confirmMsg);
  });
}

/**
 * Generate a 32-byte random challenge, base64-encoded.
 * Used for CTAP2 challenge-response authentication on fill requests.
 */
function generateChallenge(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Send a request to the native host and wait for its response.
 *
 * The protocol answers one request at a time and in order, so a request
 * waits for the one before it. When that one timed out, its connection is
 * closed, and this request opens a new session.
 */
function sendRequest(request: NativeRequest): Promise<NativeResponse> {
  const response = lastRequest.then(async () => {
    // A new session would end a pairing that waits for the user's code.
    if (!pairingRequired) {
      await connect();
    }
    return exchange(request);
  });
  lastRequest = response.catch(() => undefined);
  return response;
}

/**
 * Send one encrypted request and wait for the encrypted response.
 */
async function exchange(request: NativeRequest): Promise<NativeResponse> {
  if (!connected || !port || !sessionCrypto?.ready) {
    throw new Error('Not connected to xKey');
  }
  // The request, its listener and its answer all belong to this connection.
  const requestPort = port;
  const requestCrypto = sessionCrypto;

  // Serialize and encrypt.
  const plaintext = JSON.stringify(request);
  const { nonce, ciphertext } = await requestCrypto.encrypt(plaintext);
  if (port !== requestPort) {
    throw new Error('Native host disconnected');
  }

  const encMsg: EncryptedMessage = {
    type: 'encrypted',
    nonce,
    ciphertext,
  };

  // Determine timeout based on request type.
  // Fill requests need longer timeout for PIN entry + touch.
  // Vault requests wait for the user's approval in xKey.
  const isGetAction = request.autofill?.action === 'get';
  const isVault = request.type === 'vault';
  const timeoutMs = isVault ? VAULT_REQUEST_TIMEOUT_MS : isGetAction ? 45000 : 10000;

  // Wait for the response.
  const responsePromise = new Promise<unknown>((resolve, reject) => {
    // Only one request at a time (serial protocol).
    if (pendingResolve) {
      reject(new Error('A request is already in flight'));
      return;
    }
    pendingResolve = resolve;
    pendingReject = reject;

    const handler = (msg: unknown) => {
      clearTimeout(timeout);
      requestPort.onMessage.removeListener(handler);
      if (pendingResolve === resolve) {
        pendingResolve = null;
        pendingReject = null;
      }
      resolve(msg);
    };

    // An answer that comes after the timeout would reach the next request on
    // this connection, so the connection ends with the request.
    const timeout = setTimeout(() => {
      requestPort.onMessage.removeListener(handler);
      // A disconnect may have ended this request and let the next one start.
      if (port === requestPort) {
        disconnect();
      }
      reject(new Error('Native host response timeout'));
    }, timeoutMs);

    requestPort.onMessage.addListener(handler);
  });

  // Send the encrypted message.
  requestPort.postMessage(encMsg);

  // Wait for and decrypt response.
  const rawResponse = await responsePromise;
  const encResp = rawResponse as EncryptedMessage;

  if (encResp.type !== 'encrypted') {
    // Could be an error message from the host before encryption.
    const errResp = rawResponse as { type: string; error?: string };
    if (errResp.error) {
      throw new Error(errResp.error);
    }
    throw new Error('Unexpected response type from native host');
  }

  const decrypted = await requestCrypto.decrypt(encResp.nonce, encResp.ciphertext);
  const response: NativeResponse = JSON.parse(decrypted);

  if (response.status === 'error') {
    throw new Error(response.error || 'Unknown error from xKey');
  }

  return response;
}

/**
 * Register the onDisconnect handler on the current port.
 * Extracted to avoid duplicate handler registration.
 */
function wireDisconnectHandler(): void {
  if (!port) return;
  port.onDisconnect.addListener(() => {
    const lastError = chrome.runtime.lastError?.message || 'disconnected';
    console.warn('[xKey] Native host disconnected:', lastError);
    handleDisconnect();
  });
}

/**
 * Tear down the native messaging connection and session state.
 */
function disconnect(): void {
  if (sessionTimer) {
    clearTimeout(sessionTimer);
    sessionTimer = null;
  }
  if (port) {
    try {
      port.disconnect();
    } catch {
      // Ignore errors during cleanup.
    }
    port = null;
  }
  sessionCrypto = null;
  connected = false;
  pairingRequired = false;
  pairingPeerPubKey = null;
  pendingResolve = null;
  pendingReject = null;
}

/**
 * Handle native host disconnection.
 */
function handleDisconnect(): void {
  const savedReject = pendingReject;
  disconnect();
  savedReject?.(new Error('Native host disconnected'));
}

/**
 * Reset the session inactivity timer.
 */
function resetSessionTimer(): void {
  if (sessionTimer) {
    clearTimeout(sessionTimer);
    sessionTimer = null;
  }
  if (sessionTimeoutSec > 0) {
    sessionTimer = setTimeout(() => {
      console.log('[xKey] Session timeout, disconnecting');
      disconnect();
    }, sessionTimeoutSec * 1000);
  }
}

// ---------------------------------------------------------------------------
// Browser focus
// ---------------------------------------------------------------------------

/**
 * Bring the browser window that initiated the fill request back into focus.
 * Called after a successful credential or TOTP fill so the user doesn't
 * have to manually switch back from the xKey desktop app.
 */
async function focusSenderWindow(sender: chrome.runtime.MessageSender): Promise<void> {
  const windowId = sender.tab?.windowId;
  if (windowId != null) {
    try {
      await chrome.windows.update(windowId, { focused: true });
    } catch {
      // Best-effort — ignore if the window was closed or not focusable.
    }
  }
}

// ---------------------------------------------------------------------------
// Message handling
// ---------------------------------------------------------------------------

interface SearchMessage { type: 'search'; domain: string }
interface FillMessage { type: 'fill'; id: string; challenge?: string }
interface TOTPMessage { type: 'totp'; domain: string }
interface TOTPByIDMessage { type: 'totp_by_id'; id: string }
interface StatusMessage { type: 'status' }
interface PairingSubmitMessage { type: 'pairing_submit'; code: string }
interface PairingCancelMessage { type: 'pairing_cancel' }
interface CheckCredentialMessage {
  type: 'check_credential';
  domain: string;
  username: string;
  password: string;
}
interface SaveCredentialMessage {
  type: 'save_credential';
  domain: string;
  username: string;
  password: string;
  title: string;
}
interface UpdateCredentialMessage {
  type: 'update_credential';
  id: string;
  domain: string;
  username: string;
  password: string;
}
interface IgnoreDomainMessage { type: 'ignore_domain'; domain: string }
interface UnlockMessage { type: 'unlock'; pin: string }
interface ReconnectMessage { type: 'reconnect' }
interface VaultUnlockMessage { type: 'vault_unlock_key_factor'; fingerprints: unknown }

/** Messages about the offer that is kept for the sender's tab. */
type OfferMessage =
  | { type: 'pending_offer' }
  | { type: 'accept_offer'; offer_id: string }
  | { type: 'drop_offer'; offer_id: string };

type IncomingMessage =
  | SearchMessage
  | FillMessage
  | TOTPMessage
  | TOTPByIDMessage
  | StatusMessage
  | PairingSubmitMessage
  | PairingCancelMessage
  | CheckCredentialMessage
  | SaveCredentialMessage
  | UpdateCredentialMessage
  | IgnoreDomainMessage
  | UnlockMessage
  | ReconnectMessage
  | VaultUnlockMessage;

/**
 * Handle a message from the content script or popup.
 */
async function handleMessage(
  message: IncomingMessage,
  _sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  try {
    // Handle pairing cancel — allows popup to force a fresh connection.
    if (message.type === 'pairing_cancel') {
      disconnect();
      return { type: 'pairing_cancelled' };
    }

    // Handle pairing status query without connecting.
    if (message.type === 'status' && pairingRequired) {
      // If the port died while waiting for pairing, reset and allow fresh connect.
      if (!port) {
        disconnect();
      } else {
        return { type: 'pairing_status', required: true };
      }
    }

    // Handle pairing code submission.
    if (message.type === 'pairing_submit') {
      const result = await submitPairingCode(message.code);
      if (result.success) {
        return { type: 'pairing_ok' };
      }
      return { type: 'pairing_failed', error: result.error };
    }

    // If pairing is required, don't proceed with other requests.
    if (pairingRequired) {
      // Stale pairing state with dead port — reset.
      if (!port) {
        disconnect();
      } else {
        return { type: 'pairing_status', required: true };
      }
    }

    if (!connected) {
      await connect();
    }

    // If connect triggered pairing, report it.
    if (pairingRequired) {
      return { type: 'pairing_status', required: true };
    }

    resetSessionTimer();

    switch (message.type) {
      case 'search': {
        // Collect domains to search: current domain + tab navigation history.
        // This handles SSO redirects (e.g. site.com → okta.com) by also
        // searching for credentials stored against previously visited domains.
        const domains = new Set<string>([message.domain]);
        const tabId = _sender.tab?.id;
        if (tabId != null) {
          const history = tabDomainHistory.get(tabId);
          if (history) {
            for (const d of history) {
              domains.add(d);
            }
          }
        }

        // Search all related domains and merge results (deduplicated by ID).
        const allCreds: Array<{
          id: string; title: string; username: string;
          url: string; has_totp: boolean; totp_id?: string;
        }> = [];
        const seenIds = new Set<string>();

        for (const domain of domains) {
          const resp = await sendRequest({
            type: 'autofill',
            autofill: { action: 'search', domain },
          });
          for (const cred of resp.autofill?.credentials ?? []) {
            if (!seenIds.has(cred.id)) {
              seenIds.add(cred.id);
              allCreds.push(cred);
            }
          }
        }

        return { type: 'credentials', data: allCreds };
      }

      case 'fill': {
        // Generate a 32-byte random challenge for CTAP2 authentication.
        const challenge = generateChallenge();
        const resp = await sendRequest({
          type: 'autofill',
          autofill: { action: 'get', id: message.id, challenge },
        });
        // Bring the browser back into focus after PIN + touch in xKey app.
        if (resp.autofill?.fill) {
          await focusSenderWindow(_sender);
        }
        return { type: 'fill_result', data: resp.autofill?.fill, message: resp.error };
      }

      case 'totp': {
        const resp = await sendRequest({
          type: 'autofill',
          autofill: { action: 'totp', domain: message.domain },
        });
        if (resp.autofill?.totp) {
          await focusSenderWindow(_sender);
        }
        return { type: 'totp_result', data: resp.autofill?.totp };
      }

      case 'totp_by_id': {
        const resp = await sendRequest({
          type: 'autofill',
          autofill: { action: 'totp_by_id', id: message.id },
        });
        if (resp.autofill?.totp) {
          await focusSenderWindow(_sender);
        }
        return { type: 'totp_result', data: resp.autofill?.totp };
      }

      case 'status': {
        const resp = await sendRequest({
          type: 'autofill',
          autofill: { action: 'status' },
        });
        return { type: 'status_result', data: resp.autofill?.status };
      }

      case 'check_credential': {
        // Search for any credential matching this domain + username.
        // Returns exists:true when at least one match is found so the
        // content script knows not to offer a duplicate save prompt, and
        // password_differs when it has another password than the submitted one.
        const resp = await sendRequest({
          type: 'autofill',
          autofill: { action: 'search', domain: message.domain },
        });
        const creds = resp.autofill?.credentials ?? [];
        const exists = creds.some(
          (c) => c.username === message.username,
        );
        if (!exists) {
          return { type: 'check_result', exists };
        }
        // Only xKey can compare the passwords. A save never changes a stored
        // login: for one that exists it only reports whether they differ.
        const probe = await sendRequest({
          type: 'autofill',
          autofill: {
            action: 'save',
            domain: message.domain,
            username: message.username,
            password: message.password,
          },
        });
        return {
          type: 'check_result',
          exists,
          password_differs: probe.autofill?.password_differs === true,
          existing_id: probe.autofill?.existing_id,
        };
      }

      case 'save_credential': {
        const resp = await sendRequest({
          type: 'autofill',
          autofill: {
            action: 'save',
            domain: message.domain,
            username: message.username,
            password: message.password,
            title: message.title,
          },
        });
        return {
          type: 'save_result',
          success: resp.autofill?.saved === true,
          exists: resp.autofill?.exists === true,
          password_differs: resp.autofill?.password_differs === true,
          existing_id: resp.autofill?.existing_id,
          message: resp.error,
        };
      }

      case 'update_credential': {
        const resp = await sendRequest({
          type: 'autofill',
          autofill: {
            action: 'update',
            id: message.id,
            domain: message.domain,
            username: message.username,
            password: message.password,
          },
        });
        return {
          type: 'save_result',
          success: resp.autofill?.updated === true,
          message: resp.error,
        };
      }

      case 'ignore_domain': {
        // Ask the native host to suppress save prompts for this domain.
        const resp = await sendRequest({
          type: 'autofill',
          autofill: { action: 'ignore_domain', domain: message.domain },
        });
        const success = resp.status === 'ok';
        return { type: 'save_result', success };
      }

      case 'unlock': {
        const unlockMsg = message as UnlockMessage;
        const resp = await sendRequest({
          type: 'unlock',
          unlock: { pin: unlockMsg.pin },
        } as unknown as NativeRequest);
        const unlockResult = (resp as unknown as { unlock?: { success: boolean; error?: string } }).unlock;
        if (unlockResult?.success) {
          return { type: 'unlock_result', success: true };
        }
        return { type: 'unlock_result', success: false, error: unlockResult?.error || resp.error || 'Unlock failed' };
      }

      case 'vault_unlock_key_factor': {
        // The console asks xKey to unlock the password vault with a key
        // factor. The origin is the browser's, never the page's; xKey
        // refuses any page that is not the console, asks the user, and
        // unlocks over its own connection -- nothing secret comes back.
        const request = buildVaultUnlockRequest(senderOrigin(_sender), (message as VaultUnlockMessage).fingerprints);
        const resp = await sendRequest(request as unknown as NativeRequest);
        if (resp.status === 'ok') {
          await focusSenderWindow(_sender);
        }
        return { type: 'vault_unlock_result', ...vaultUnlockResult(resp as never) };
      }

      case 'reconnect': {
        // connect() was already called above when !connected.
        const status = await sendRequest({ type: 'autofill', autofill: { action: 'status' } });
        const locked = status.autofill?.status?.app_locked ?? false;
        if (locked) {
          try {
            await sendRequest({ type: 'autofill', autofill: { action: 'focus' } });
          } catch {
            // Best-effort: bring xKey to foreground so the user can unlock.
          }
        }
        return { type: 'reconnect_result', connected: true, locked };
      }

      default: {
        return { type: 'error', message: 'Unknown message type' };
      }
    }
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return { type: 'error', message: errMsg };
  }
}

/** Answer a message about an offer here, and every other one through xKey. */
async function answerMessage(
  message: IncomingMessage | OfferMessage,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  switch (message.type) {
    case 'check_credential':
      return checkAndKeepOffer(message, sender);
    case 'pending_offer':
      return describeOffer(sender);
    case 'accept_offer':
      return acceptOffer(message.offer_id, sender);
    case 'drop_offer': {
      const offer = offerFor(sender);
      if (offer?.id === message.offer_id) dropOffer(offer);
      return { type: 'offer_dropped' };
    }
    default:
      return handleMessage(message, sender);
  }
}

// Register message listener.
chrome.runtime.onMessage.addListener(
  (message: unknown, sender: chrome.runtime.MessageSender, sendResponse: (response?: unknown) => void) => {
    answerMessage(message as IncomingMessage | OfferMessage, sender).then(sendResponse);
    return true; // Keep the message channel open for async response.
  },
);
