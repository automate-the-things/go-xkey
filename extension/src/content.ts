// xKey AutoFill Extension - Content Script
//
// Injected into web pages to detect login forms, inject field icons,
// and fill credentials received from the background service worker.
//
// This file is self-contained (no ES module imports) because content
// scripts are injected by the browser, not loaded as modules.

/// <reference types="chrome" />

// ---------------------------------------------------------------------------
// Inline types (content scripts cannot use ES module imports)
// ---------------------------------------------------------------------------

interface XKeyCredential {
  id: string;
  title: string;
  username: string;
  url: string;
  has_totp: boolean;
  totp_id?: string;
}

interface XKeyFillResult {
  username: string;
  password: string;
}

interface DetectedForm {
  usernameField: HTMLInputElement | null;
  passwordField: HTMLInputElement | null;
  totpField: HTMLInputElement | null;
  /** True when this form was detected as username-only (no password field visible). */
  usernameOnly: boolean;
  /** True when this form represents a standalone TOTP/OTP field. */
  totpOnly: boolean;
}

// ---------------------------------------------------------------------------
// Form detection
// ---------------------------------------------------------------------------

/** Username-like input selectors, ordered by specificity. */
const USERNAME_SELECTORS = [
  'input[autocomplete="username"]',
  'input[autocomplete="email"]',
  'input[name="username"]',
  'input[name="user"]',
  'input[name="login"]',
  'input[name="email"]',
  'input[id="username"]',
  'input[id="user"]',
  'input[id="login"]',
  'input[id="email"]',
  'input[type="email"]',
  // NOTE: input[type="text"] intentionally excluded — it is too broad and
  // matches search boxes, comment fields, and other non-login inputs.
  // Candidate text inputs are picked up via findUsernameInContainer()
  // only after passing the isExcludedField() guard.
];

/** TOTP / MFA input selectors. */
const TOTP_SELECTORS = [
  'input[autocomplete="one-time-code"]',
  'input[name*="totp"]',
  'input[name*="otp"]',
  'input[name*="mfa"]',
  'input[name*="2fa"]',
  'input[name*="verification"]',
  'input[name*="authenticator"]',
  'input[name*="passcode"]',
  'input[id*="totp"]',
  'input[id*="otp"]',
  'input[id*="mfa"]',
  'input[id*="passcode"]',
];

// ---------------------------------------------------------------------------
// Login context detection heuristic
// ---------------------------------------------------------------------------

/** Patterns in the page URL path that indicate a login page. */
const LOGIN_PATH_PATTERNS = [
  '/login',
  '/signin',
  '/sign-in',
  '/auth',
  '/sso',
  '/authenticate',
  '/session',
  '/account/login',
  '/oauth',
];

/** Button text patterns (lower-cased) that indicate a login submit action. */
const LOGIN_BUTTON_TEXT_PATTERNS = [
  'sign in',
  'log in',
  'login',
  'signin',
  'next',
  'continue',
  'submit',
  'verify',
];

/**
 * Determine whether a username input field sits in a "login context".
 *
 * A field is in a login context when ANY of these hold:
 *  - The page URL path contains a common login keyword.
 *  - It lives inside a <form> that looks like a login form (has a password
 *    field, has a login-like action/id/class, or has a login submit button).
 *  - A submit-like button is nearby in a login-flavoured container.
 *
 * Plain <form> membership is NOT sufficient — search forms and comment
 * forms are also wrapped in <form> elements.
 */
function isLoginContext(field: HTMLInputElement): boolean {
  // URL path heuristic.
  const pathname = window.location.pathname.toLowerCase();
  for (const pattern of LOGIN_PATH_PATTERNS) {
    if (pathname.includes(pattern)) return true;
  }

  // Inside a <form> — but only if that form looks like a login form.
  const form = field.closest('form');
  if (form) {
    // Form contains a password field → definitely a login form.
    if (form.querySelector('input[type="password"]')) return true;
    // Form action, id, or class suggests authentication.
    const formStr =
      ((form as HTMLFormElement).action || '') +
      ' ' +
      (form.id || '') +
      ' ' +
      (form.className || '');
    if (/login|signin|sign.?in|auth|sso|log.?in/i.test(formStr)) return true;
    // Form has a login-flavoured submit button.
    if (hasLoginButton(form)) return true;
    // Generic form (e.g. search, comment) — do not assume login.
  }

  // Look for a submit button in the nearest meaningful login-flavoured container.
  const container = field.closest(
    '[role="form"], [role="dialog"], [class*="login"], [class*="auth"], [id*="login"], [id*="auth"]',
  );
  if (container && hasLoginButton(container)) return true;

  return false;
}

/**
 * Patterns in field name/id/placeholder that indicate the field is NOT a
 * login username — search inputs, comment fields, personal details, etc.
 */
const EXCLUDED_FIELD_PATTERNS: RegExp[] = [
  /\bsearch\b/i,
  /\bquery\b/i,
  /^q$/i,
  /\bkeyword/i,
  /\bfind\b/i,
  /\bcomment/i,
  /\bmessage/i,
  /\bnote\b/i,
  /\bdescription/i,
  /\bcontent\b/i,
  /\bbody\b/i,
  /\baddress/i,
  /\bstreet/i,
  /\bcity\b/i,
  /\bstate\b/i,
  /\bzip\b/i,
  /\bpostal/i,
  /\bcountry/i,
  /\bcompany/i,
  /\borganization/i,
  /\borg\b/i,
  /\btitle\b/i,
  /\bsubject\b/i,
  /\btopic\b/i,
  /first.?name/i,
  /last.?name/i,
  /full.?name/i,
  /display.?name/i,
  /\bcoupon/i,
  /\bpromo\b/i,
  /\bdiscount/i,
  /\bvoucher/i,
  /\bcaptcha/i,
  /\brecaptcha/i,
  /\bamount\b/i,
  /\bprice\b/i,
  /\bquantity\b/i,
  /\bqty\b/i,
];

/** autocomplete attribute values that identify non-login fields. */
const EXCLUDED_AUTOCOMPLETE_VALUES = new Set([
  'off',
  'name',
  'given-name',
  'family-name',
  'additional-name',
  'address-line1',
  'address-line2',
  'address-level1',
  'address-level2',
  'postal-code',
  'country',
  'country-name',
  'tel',
  'tel-national',
  'organization',
  'organization-title',
  'cc-name',
  'cc-number',
  'cc-exp',
  'cc-csc',
  'bday',
  'sex',
  'url',
  'photo',
  'search',
]);

/**
 * Return true when a field should NEVER receive an xKey icon.
 *
 * Covers:
 *  - Non-text input types (number, date, range, color, file, …)
 *  - Search / combobox ARIA roles
 *  - Fields whose name / id / placeholder match non-login patterns
 *  - Fields with autocomplete values that identify non-login data
 */
function isExcludedField(field: HTMLInputElement): boolean {
  const type = field.type.toLowerCase();
  // Allow only the input types that can hold a username or password.
  if (type !== 'text' && type !== 'email' && type !== 'tel' && type !== 'password') {
    return true;
  }

  // ARIA role exclusion.
  const role = field.getAttribute('role') || '';
  if (role === 'search' || role === 'combobox') return true;
  if (field.closest('[role="search"]')) return true;

  // autocomplete attribute exclusion.
  const autocomplete = (field.getAttribute('autocomplete') || '').toLowerCase().trim();
  if (EXCLUDED_AUTOCOMPLETE_VALUES.has(autocomplete)) return true;

  // Name / id / placeholder pattern exclusion.
  const name = (field.name || '').toLowerCase();
  const id = (field.id || '').toLowerCase();
  const placeholder = (field.placeholder || '').toLowerCase();

  for (const pattern of EXCLUDED_FIELD_PATTERNS) {
    if (pattern.test(name) || pattern.test(id) || pattern.test(placeholder)) return true;
  }

  return false;
}

/**
 * Check whether a container holds a submit-like button.
 */
function hasLoginButton(container: Element): boolean {
  // Explicit submit controls.
  const explicitSubmits = container.querySelectorAll(
    'button[type="submit"], input[type="submit"]',
  );
  if (explicitSubmits.length > 0) return true;

  // Buttons whose text matches a login keyword.
  const buttons = container.querySelectorAll('button, [role="button"]');
  for (const btn of buttons) {
    const text = (btn.textContent ?? '').trim().toLowerCase();
    for (const pattern of LOGIN_BUTTON_TEXT_PATTERNS) {
      if (text.includes(pattern)) return true;
    }
  }

  return false;
}

// ---------------------------------------------------------------------------
// Form detection
// ---------------------------------------------------------------------------

/**
 * Detect login forms on the page by locating visible password fields
 * and their associated username fields.
 */
function detectForms(): DetectedForm[] {
  const passwordFields = document.querySelectorAll<HTMLInputElement>(
    'input[type="password"]:not([aria-hidden="true"])',
  );

  const forms: DetectedForm[] = [];

  for (const pwField of passwordFields) {
    // Skip hidden or invisible fields.
    if (!isVisible(pwField)) continue;

    const usernameField = findUsernameField(pwField);
    forms.push({
      usernameField,
      passwordField: pwField,
      totpField: null,
      usernameOnly: false,
      totpOnly: false,
    });
  }

  return forms;
}

/**
 * Check if an element is visible in the page (not hidden, not zero-size).
 */
function isVisible(el: HTMLElement): boolean {
  if (el.offsetWidth === 0 && el.offsetHeight === 0) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden') return false;
  return true;
}

/**
 * Find the username field associated with a password field.
 *
 * Strategy 1: Look within the same <form> element.
 * Strategy 2: Walk backwards through preceding siblings/parents in the DOM.
 */
function findUsernameField(passwordField: HTMLInputElement): HTMLInputElement | null {
  // Strategy 1: Same <form> element.
  const form = passwordField.closest('form');
  if (form) {
    const candidate = findUsernameInContainer(form, passwordField);
    if (candidate) return candidate;
  }

  // Strategy 2: Walk up to find a common container, then search within it.
  const container = passwordField.closest('div[class], section, main, body');
  if (container) {
    const candidate = findUsernameInContainer(container, passwordField);
    if (candidate) return candidate;
  }

  return null;
}

/**
 * Search for a username-like input within a container element that
 * appears before the given password field in DOM order.
 */
function findUsernameInContainer(
  container: Element,
  passwordField: HTMLInputElement,
): HTMLInputElement | null {
  const selectorStr = USERNAME_SELECTORS.join(',');
  const candidates = container.querySelectorAll<HTMLInputElement>(selectorStr);

  // Find candidates that precede the password field in DOM order.
  let bestCandidate: HTMLInputElement | null = null;

  for (const candidate of candidates) {
    // Skip the password field itself.
    if (candidate === passwordField) continue;
    // Skip hidden fields.
    if (candidate.type === 'hidden' || !isVisible(candidate)) continue;
    // Skip TOTP/OTP fields — they should not be treated as username inputs.
    if (isTOTPField(candidate)) continue;
    // Skip search boxes, comment fields, address fields, etc.
    if (isExcludedField(candidate)) continue;
    // Must appear before the password field in document order.
    if (passwordField.compareDocumentPosition(candidate) & Node.DOCUMENT_POSITION_PRECEDING) {
      bestCandidate = candidate;
    }
  }

  // If no match from the named/typed selectors, scan ALL visible text inputs
  // in the container that precede the password field, applying the exclusion
  // guard. This handles sites that use generic <input type="text"> for the
  // username without any identifying attributes.
  if (!bestCandidate) {
    const allTextInputs = container.querySelectorAll<HTMLInputElement>('input[type="text"]');
    for (const candidate of allTextInputs) {
      if (candidate === passwordField) continue;
      if (!isVisible(candidate)) continue;
      if (isTOTPField(candidate)) continue;
      if (isExcludedField(candidate)) continue;
      if (passwordField.compareDocumentPosition(candidate) & Node.DOCUMENT_POSITION_PRECEDING) {
        bestCandidate = candidate;
      }
    }
  }

  return bestCandidate;
}

/**
 * Detect TOTP / MFA input fields on the page.
 */
function detectTOTPFields(): HTMLInputElement[] {
  const selectorStr = TOTP_SELECTORS.join(',');
  const fields = document.querySelectorAll<HTMLInputElement>(selectorStr);
  return Array.from(fields).filter(isVisible);
}

/**
 * Check whether a specific input field matches any TOTP/OTP selector.
 */
function isTOTPField(field: HTMLInputElement): boolean {
  for (const sel of TOTP_SELECTORS) {
    if (field.matches(sel)) return true;
  }
  return false;
}

/**
 * Detect standalone TOTP/OTP forms (fields that should get an xKey icon
 * for on-demand TOTP fill instead of auto-filling immediately).
 *
 * Returns DetectedForm entries with `totpOnly: true` so the icon click
 * handler knows to call fillTOTP() rather than requestCredentials().
 */
function detectTOTPForms(): DetectedForm[] {
  const totpFields = detectTOTPFields();
  const forms: DetectedForm[] = [];

  for (const field of totpFields) {
    // Skip if already has an xKey icon.
    if (field.dataset.xkeyIcon === 'true') continue;

    forms.push({
      usernameField: null,
      passwordField: null,
      totpField: field,
      usernameOnly: false,
      totpOnly: true,
    });
  }

  return forms;
}

/**
 * Detect username-only login forms (no visible password field on the page).
 *
 * This handles multi-step SPA login flows (e.g. Okta, Microsoft, Google)
 * where the username is collected first and the password field appears
 * only after submitting the username.
 *
 * Returns an empty array when password fields are already visible,
 * because password-bearing forms are handled by `detectForms()`.
 */
function detectUsernameOnlyForms(): DetectedForm[] {
  // If any visible password field exists, defer to detectForms().
  const passwordFields = document.querySelectorAll<HTMLInputElement>(
    'input[type="password"]:not([aria-hidden="true"])',
  );
  for (const pwField of passwordFields) {
    if (isVisible(pwField)) return [];
  }

  const forms: DetectedForm[] = [];

  // Combine named/typed selectors with a plain text-input sweep so that
  // sites using generic <input type="text"> without identifying attributes
  // are still covered. Deduplication via a Set prevents double-processing.
  const selectorStr = USERNAME_SELECTORS.join(',') + ', input[type="text"]';
  const seen = new Set<HTMLInputElement>();
  const candidates = document.querySelectorAll<HTMLInputElement>(selectorStr);

  for (const candidate of candidates) {
    if (seen.has(candidate)) continue;
    seen.add(candidate);

    if (candidate.type === 'hidden' || !isVisible(candidate)) continue;
    // Skip fields that match TOTP selectors — these are OTP/MFA inputs,
    // not username fields (e.g. Google Authenticator OTP field on Okta).
    if (isTOTPField(candidate)) continue;
    // Skip search boxes, comment fields, address fields, etc.
    if (isExcludedField(candidate)) continue;
    // Must be in a login context (inside login form, near submit button, or login URL).
    if (!isLoginContext(candidate)) continue;

    // Only inject on the first qualifying field to avoid duplicate icons.
    forms.push({
      usernameField: candidate,
      passwordField: null,
      totpField: null,
      usernameOnly: true,
      totpOnly: false,
    });
    break;
  }

  return forms;
}

// ---------------------------------------------------------------------------
// Field icon injection
// ---------------------------------------------------------------------------

/**
 * Compute the right offset for the xKey icon to avoid overlapping with
 * existing UI elements at the right edge of the input (e.g. password
 * reveal eye icons, clear buttons, suffix icons).
 *
 * Scans sibling elements in the parent wrapper that are positioned near
 * the right edge and vertically overlap the input, then returns a right
 * value that clears them.
 */
function computeIconRightOffset(target: HTMLInputElement): number {
  const MIN_RIGHT = 8;
  const ICON_GAP = 6;

  const wrapper = target.parentElement;
  if (!wrapper) return MIN_RIGHT;

  const wrapperRect = wrapper.getBoundingClientRect();
  const targetRect = target.getBoundingClientRect();

  // If rects have no dimensions yet (e.g. hidden), fall back.
  if (wrapperRect.width === 0 || targetRect.width === 0) return MIN_RIGHT;

  let maxOccupiedFromRight = 0;

  for (const child of wrapper.children) {
    if (child === target) continue;
    const el = child as HTMLElement;
    if (el.classList?.contains('xkey-autofill-icon')) continue;
    if (el.offsetWidth === 0 || el.offsetHeight === 0) continue;

    const childRect = el.getBoundingClientRect();

    // Must vertically overlap the input field.
    if (childRect.top >= targetRect.bottom || childRect.bottom <= targetRect.top) continue;

    // Must be within 60px of the wrapper's right edge.
    const distFromRight = wrapperRect.right - childRect.right;
    if (distFromRight > 60) continue;

    // How far from the right edge does this element extend?
    const occupiedFromRight = wrapperRect.right - childRect.left;
    if (occupiedFromRight > maxOccupiedFromRight) {
      maxOccupiedFromRight = occupiedFromRight;
    }
  }

  if (maxOccupiedFromRight > MIN_RIGHT) {
    return maxOccupiedFromRight + ICON_GAP;
  }

  return MIN_RIGHT;
}

/**
 * Inject the xKey icon overlay on detected login fields.
 *
 * For password forms the icon is placed on BOTH the username and password
 * fields so the user can choose which credential to fill from either field.
 * For username-only forms the icon is placed on the username field.
 * Clicking the icon triggers a credential search against the xKey daemon.
 */
function injectFieldIcons(forms: DetectedForm[]): void {
  for (const form of forms) {
    if (form.totpOnly) {
      injectIconOnField(form.totpField, true, false, null);
    } else if (form.usernameOnly) {
      injectIconOnField(form.usernameField, false, true, form.usernameField);
    } else {
      // Standard form: icon on both username AND password fields.
      // Username icon: chooser fills username only (no PIN prompt).
      injectIconOnField(form.usernameField, false, true, form.usernameField);
      // Password icon: chooser fills both fields (with PIN + touch).
      injectIconOnField(form.passwordField, false, false, form.passwordField);
    }
  }
}

/**
 * Inject a single xKey icon on a target input field.
 *
 * @param target - The input field to attach the icon to.
 * @param isTOTP - True if this is a TOTP field (fills OTP code, not credentials).
 * @param usernameOnly - True if clicking should fill only the username (no PIN).
 * @param capturedField - Field reference captured at injection time for
 *   username-only fills (avoids re-detection after async round-trip).
 */
function injectIconOnField(
  target: HTMLInputElement | null,
  isTOTP: boolean,
  usernameOnly: boolean,
  capturedField: HTMLInputElement | null,
): void {
  if (!target) return;
  if (target.dataset.xkeyIcon === 'true') return;

  const icon = document.createElement('div');
  icon.className = 'xkey-autofill-icon';
  icon.title = isTOTP ? 'Fill TOTP with xKey' : 'Fill with xKey';
  // SVG key icon (inline to avoid external resource loading).
  icon.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#666" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`;

  // Compute right offset to avoid overlapping sibling UI (eye icons, etc.).
  const rightPx = computeIconRightOffset(target);

  icon.style.cssText = [
    'position: absolute',
    `right: ${rightPx}px`,
    'top: 50%',
    'transform: translateY(-50%)',
    'cursor: pointer',
    'z-index: 999999',
    'width: 24px',
    'height: 24px',
    'display: flex',
    'align-items: center',
    'justify-content: center',
    'opacity: 0.6',
    'transition: opacity 0.15s',
    'border-radius: 4px',
    'background: transparent',
  ].join(';');

  icon.addEventListener('mouseenter', () => {
    icon.style.opacity = '1';
    icon.style.background = 'rgba(0,0,0,0.04)';
  });
  icon.addEventListener('mouseleave', () => {
    icon.style.opacity = '0.6';
    icon.style.background = 'transparent';
  });

  icon.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (isTOTP) {
      fillTOTP(window.location.hostname);
    } else {
      requestCredentials(usernameOnly, capturedField);
    }
  });

  // Position the icon relative to the input's parent.
  const wrapper = target.parentElement;
  if (wrapper) {
    const wrapperStyle = window.getComputedStyle(wrapper);
    if (wrapperStyle.position === 'static') {
      wrapper.style.position = 'relative';
    }
    wrapper.appendChild(icon);
  }

  target.dataset.xkeyIcon = 'true';
}

// ---------------------------------------------------------------------------
// Waiting indicator (shown during CTAP2 challenge-response auth)
// ---------------------------------------------------------------------------

/**
 * Show a full-page waiting indicator while the user enters their PIN
 * and touches the xKey device. Uses a Shadow DOM for style isolation.
 *
 * Returns a dismiss function to remove the indicator.
 */
/**
 * Show a brief hint near the top of the page when the extension requires pairing.
 * Auto-dismisses after 4 seconds.
 */
function showPairingHint(): void {
  // Don't stack hints.
  if (document.getElementById('xkey-pairing-hint')) return;

  const host = document.createElement('div');
  host.id = 'xkey-pairing-hint';
  host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:auto;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const card = document.createElement('div');
  card.style.cssText = 'background:#EEF2FF;border:1px solid #C7D2FE;border-radius:8px;padding:12px 16px;font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:280px;box-shadow:0 4px 12px rgba(0,0,0,0.15);';

  const title = document.createElement('div');
  title.style.cssText = 'font-size:14px;font-weight:600;color:#3730A3;margin-bottom:4px;';
  title.textContent = 'xKey: Pairing Required';

  const body = document.createElement('div');
  body.style.cssText = 'font-size:12px;color:#4B5563;';
  body.textContent = 'Click the xKey extension icon in your toolbar to complete pairing.';

  card.append(title, body);
  shadow.appendChild(card);
  document.body.appendChild(host);

  setTimeout(() => host.remove(), 4000);
}

/**
 * Show a hint when the browser extension autofill is disabled in xKey settings.
 * Auto-dismisses after 5 seconds.
 */
function showDisabledHint(): void {
  if (document.getElementById('xkey-disabled-hint')) return;

  const host = document.createElement('div');
  host.id = 'xkey-disabled-hint';
  host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:auto;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const card = document.createElement('div');
  card.style.cssText = 'background:#FEF3C7;border:1px solid #FCD34D;border-radius:8px;padding:12px 16px;font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:300px;box-shadow:0 4px 12px rgba(0,0,0,0.15);';

  const title = document.createElement('div');
  title.style.cssText = 'font-size:14px;font-weight:600;color:#92400E;margin-bottom:4px;';
  title.textContent = 'xKey: AutoFill Disabled';

  const body = document.createElement('div');
  body.style.cssText = 'font-size:12px;color:#78350F;';
  body.textContent = 'Browser extension autofill is turned off. Open xKey \u2192 Settings \u2192 Browser to enable it.';

  card.append(title, body);
  shadow.appendChild(card);
  document.body.appendChild(host);

  setTimeout(() => host.remove(), 5000);
}

/**
 * Show a hint when the xKey app is locked (auto-lock or manual lock).
 * Auto-dismisses after 5 seconds.
 */
function showLockedHint(): void {
  if (document.getElementById('xkey-locked-hint')) return;

  const host = document.createElement('div');
  host.id = 'xkey-locked-hint';
  host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:auto;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const card = document.createElement('div');
  card.style.cssText = 'background:#FEE2E2;border:1px solid #FCA5A5;border-radius:8px;padding:12px 16px;font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:300px;box-shadow:0 4px 12px rgba(0,0,0,0.15);';

  const title = document.createElement('div');
  title.style.cssText = 'font-size:14px;font-weight:600;color:#991B1B;margin-bottom:4px;';
  title.textContent = 'xKey: App Locked';

  const body = document.createElement('div');
  body.style.cssText = 'font-size:12px;color:#7F1D1D;';
  body.textContent = 'xKey is locked. Unlock the app to use autofill.';

  card.append(title, body);
  shadow.appendChild(card);
  document.body.appendChild(host);

  setTimeout(() => host.remove(), 5000);
}

/**
 * Show a hint when xKey is not running or was restarted.
 * Auto-dismisses after 5 seconds.
 */
function showReconnectingHint(): void {
  if (document.getElementById('xkey-reconnect-hint')) return;

  const host = document.createElement('div');
  host.id = 'xkey-reconnect-hint';
  host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:auto;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const card = document.createElement('div');
  card.style.cssText = 'background:#DBEAFE;border:1px solid #93C5FD;border-radius:8px;padding:12px 16px;font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:300px;box-shadow:0 4px 12px rgba(0,0,0,0.15);';

  const title = document.createElement('div');
  title.style.cssText = 'font-size:14px;font-weight:600;color:#1E40AF;margin-bottom:4px;';
  title.textContent = 'xKey: Not Connected';

  const body = document.createElement('div');
  body.style.cssText = 'font-size:12px;color:#1E3A5F;';
  body.textContent = 'xKey is not running or was restarted. Click the icon again after xKey is ready.';

  card.append(title, body);
  shadow.appendChild(card);
  document.body.appendChild(host);

  setTimeout(() => host.remove(), 5000);
}

/**
 * Show a short message about a refused save, update or fill.
 * Auto-dismisses after 5 seconds.
 */
function showMessageHint(title: string, message: string): void {
  // The newest message replaces an older one.
  document.getElementById('xkey-message-hint')?.remove();

  const host = document.createElement('div');
  host.id = 'xkey-message-hint';
  host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:auto;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const card = document.createElement('div');
  card.style.cssText = 'background:#FEF3C7;border:1px solid #FCD34D;border-radius:8px;padding:12px 16px;font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:300px;box-shadow:0 4px 12px rgba(0,0,0,0.15);';

  const titleEl = document.createElement('div');
  titleEl.style.cssText = 'font-size:14px;font-weight:600;color:#92400E;margin-bottom:4px;';
  titleEl.textContent = title;

  const body = document.createElement('div');
  body.style.cssText = 'font-size:12px;color:#78350F;';
  body.textContent = message;

  card.append(titleEl, body);
  shadow.appendChild(card);
  document.body.appendChild(host);

  setTimeout(() => host.remove(), 5000);
}

/** Reasons xKey gives for a refusal, and what the page shows for each. */
const REFUSAL_MESSAGES: Array<[RegExp, string]> = [
  [/denied/, 'The request was denied in xKey.'],
  [/timed out|timeout/, 'xKey got no approval in time. Try again.'],
  [/too many/, 'Too many requests. Wait a minute, then try again.'],
  [/ignored list/, 'This site is on the ignored list in xKey.'],
  [/not found/, 'xKey has no such login for this site.'],
  [/offer has ended/, 'The offer has ended. Log in again to get a new one.'],
  [/read-only/, 'This login is read-only and cannot be changed.'],
];

/** The part of a background response that says why a request was refused. */
interface RefusedResponse {
  type?: string;
  message?: string;
}

/**
 * Tell the user why xKey refused a request. `refused` is the background's
 * response, or the error of a rejected sendMessage.
 */
function showRefusal(title: string, refused: unknown): void {
  const response = (refused ?? {}) as RefusedResponse;
  if (response.type === 'pairing_status') {
    showPairingHint();
    return;
  }

  const reason = (response.message ?? '').toLowerCase();
  if (reason.includes('disabled')) {
    showDisabledHint();
  } else if (reason.includes('app is locked') || reason.includes('sealed')) {
    showLockedHint();
  } else if (/not connected|disconnected|handshake/.test(reason)) {
    showReconnectingHint();
  } else {
    const known = REFUSAL_MESSAGES.find(([pattern]) => pattern.test(reason));
    showMessageHint(title, known?.[1] ?? 'xKey could not complete the request.');
  }
}

function showWaitingIndicator(): () => void {
  const host = document.createElement('div');
  host.id = 'xkey-waiting-host';
  host.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;z-index:2147483647;pointer-events:all;';
  const shadow = host.attachShadow({ mode: 'closed' });

  // Semi-transparent backdrop.
  const backdrop = document.createElement('div');
  backdrop.style.cssText = 'position:absolute;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.3);display:flex;align-items:center;justify-content:center;';

  // Centered card.
  const card = document.createElement('div');
  card.style.cssText = 'background:white;border-radius:12px;padding:24px 32px;box-shadow:0 8px 32px rgba(0,0,0,0.2);text-align:center;font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:320px;';

  // Key icon (SVG).
  const icon = document.createElement('div');
  icon.innerHTML = '<svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#4F46E5" stroke-width="2"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>';

  // Text.
  const text = document.createElement('div');
  text.style.cssText = 'margin-top:12px;font-size:16px;font-weight:600;color:#1F2937;';
  text.textContent = 'Verify with xKey...';

  const subtext = document.createElement('div');
  subtext.style.cssText = 'margin-top:8px;font-size:13px;color:#6B7280;';
  subtext.textContent = 'Enter your PIN and touch to approve in the xKey app';

  // Cancel button.
  const cancel = document.createElement('button');
  cancel.style.cssText = 'margin-top:16px;padding:8px 20px;border:1px solid #D1D5DB;border-radius:6px;background:white;color:#374151;font-size:14px;cursor:pointer;';
  cancel.textContent = 'Cancel';
  cancel.onclick = dismiss;

  card.append(icon, text, subtext, cancel);
  backdrop.appendChild(card);
  shadow.appendChild(backdrop);
  document.body.appendChild(host);

  // Auto-dismiss after 45s (matches fill timeout).
  const timer = setTimeout(dismiss, 45000);

  function dismiss() {
    clearTimeout(timer);
    host.remove();
  }

  return dismiss;
}

// ---------------------------------------------------------------------------
// Credential filling
// ---------------------------------------------------------------------------

/**
 * Set a field's value in a way that triggers framework change detection
 * (React, Angular, Vue all trap the value setter differently).
 *
 * The technique uses the native HTMLInputElement.prototype.value setter
 * to bypass framework property overrides, then dispatches the event
 * sequence that React, Angular, and Vue listen to for state updates.
 */
function setFieldValue(field: HTMLInputElement, value: string): void {
  // Focus the field first — some frameworks only process input events
  // on the active element.
  field.focus();

  // Use the native HTMLInputElement value setter to bypass framework trapping.
  const nativeSetter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    'value',
  )?.set;

  if (nativeSetter) {
    nativeSetter.call(field, value);
  } else {
    field.value = value;
  }

  // Dispatch the full event sequence that frameworks expect:
  //   focus → input → change → blur
  // Use InputEvent for 'input' (React 16+ requires it for controlled inputs).
  field.dispatchEvent(
    new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText' }),
  );
  field.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  field.dispatchEvent(new Event('blur', { bubbles: true, composed: true }));
}

/**
 * Request credentials from the background service worker for the
 * current domain.
 *
 * When `usernameOnly` is true (SPA multi-step flow), only the username
 * from the search result metadata is filled. No password is fetched or
 * cached — the password is retrieved via a fresh authenticated request
 * when the user clicks the icon on the password field.
 *
 * `targetField` is the field reference captured at icon-injection time
 * so that filling does not depend on re-detecting the form after the
 * async round-trip (the DOM may mutate during the request).
 */
async function requestCredentials(
  usernameOnly: boolean = false,
  targetField?: HTMLInputElement | null,
): Promise<void> {
  const domain = window.location.hostname;

  let response: { type: string; data?: XKeyCredential[]; message?: string } | undefined;
  try {
    response = await chrome.runtime.sendMessage({ type: 'search', domain });
  } catch (err) {
    console.error('[xKey] Failed to search credentials:', err);
    return;
  }

  // Guard: sendMessage can resolve to undefined when the service worker
  // doesn't respond or the message channel closes prematurely.
  if (!response || typeof response !== 'object') {
    console.error('[xKey] Empty or invalid response from background');
    return;
  }

  if (response.type === 'error') {
    console.error('[xKey]', response.message);
    const msg = (response.message ?? '').toLowerCase();
    if (msg.includes('extension disabled') || msg.includes('disabled')) {
      showDisabledHint();
    } else if (msg.includes('app is locked')) {
      showLockedHint();
    } else if (msg.includes('not connected') || msg.includes('disconnected') || msg.includes('handshake')) {
      showReconnectingHint();
    }
    return;
  }

  // Extension needs pairing — show a hint so the user knows to pair via the popup.
  if (response.type === 'pairing_status') {
    showPairingHint();
    return;
  }

  if (response.type === 'credentials') {
    const credentials = response.data ?? [];
    if (credentials.length === 0) return;

    if (credentials.length === 1) {
      if (usernameOnly) {
        fillUsernameFromSearch(credentials[0], targetField);
      } else {
        await fillCredential(credentials[0].id);
      }
    } else {
      showCredentialChooser(credentials, usernameOnly, targetField);
    }
  }
}

const FILL_REFUSED_TITLE = 'xKey: Not filled';

/**
 * Fill a specific credential into the first detected form on the page.
 *
 * This sends a `fill` request to the background service worker, which
 * forwards it to the xkey daemon. The daemon performs CTAP2 challenge-
 * response authentication (PIN + touch) before returning the password.
 * No credential data is cached in the content script.
 *
 * A waiting indicator overlay is shown while the user interacts with
 * the xKey app (PIN entry + touch to approve).
 */
async function fillCredential(id: string): Promise<void> {
  // Show the waiting indicator while the user authenticates.
  const dismissWaiting = showWaitingIndicator();

  let response: { type: string; data?: XKeyFillResult; message?: string } | undefined;
  try {
    response = await chrome.runtime.sendMessage({ type: 'fill', id });
  } catch (err) {
    dismissWaiting();
    console.error('[xKey] Failed to fill credential:', err);
    showRefusal(FILL_REFUSED_TITLE, err);
    return;
  }

  dismissWaiting();

  if (response?.type !== 'fill_result' || !response.data) {
    showRefusal(FILL_REFUSED_TITLE, response);
  } else {
    const forms = detectForms();
    if (forms.length > 0) {
      const form = forms[0];
      if (form.usernameField && response.data.username) {
        setFieldValue(form.usernameField, response.data.username);
      }
      if (form.passwordField && response.data.password) {
        setFieldValue(form.passwordField, response.data.password);
      }
    }
  }
}

/**
 * Fill only the username from a search result's metadata.
 *
 * This uses the credential's public metadata (username) from the search
 * response — no `fill` request is made, so no password is fetched and
 * no PIN prompt occurs. The password will be retrieved via a separate
 * authenticated request when the user clicks the icon on the password
 * field in the next step.
 *
 * `targetField` is the field captured at icon-injection time. If the
 * field is still attached to the DOM it is used directly; otherwise we
 * fall back to re-detecting the form.
 */
function fillUsernameFromSearch(
  credential: XKeyCredential,
  targetField?: HTMLInputElement | null,
): void {
  if (!credential.username) return;

  // Prefer the captured field reference (avoids re-detection failures
  // if the DOM mutated during the async search round-trip).
  let field: HTMLInputElement | null = null;
  if (targetField && targetField.isConnected) {
    field = targetField;
  } else {
    // Try standard forms first (username field on a password form),
    // then fall back to username-only forms (SPA multi-step).
    const stdForms = detectForms();
    if (stdForms.length > 0 && stdForms[0].usernameField) {
      field = stdForms[0].usernameField;
    } else {
      const uoForms = detectUsernameOnlyForms();
      field = uoForms.length > 0 ? uoForms[0].usernameField : null;
    }
  }

  if (field) {
    setFieldValue(field, credential.username);
  }
}

/**
 * Fill a TOTP code into the first detected MFA field on the page.
 */
async function fillTOTP(domain: string): Promise<void> {
  let response: { type: string; data?: { code: string }; message?: string };
  try {
    response = await chrome.runtime.sendMessage({ type: 'totp', domain });
  } catch (err) {
    console.error('[xKey] Failed to get TOTP:', err);
    const errMsg = (err instanceof Error ? err.message : String(err)).toLowerCase();
    if (errMsg.includes('not connected') || errMsg.includes('disconnected') || errMsg.includes('handshake')) {
      showReconnectingHint();
    }
    return;
  }

  if (response.type === 'totp_result' && response.data) {
    const totpFields = detectTOTPFields();
    if (totpFields.length > 0) {
      setFieldValue(totpFields[0], response.data.code);
    }
  }
}

// ---------------------------------------------------------------------------
// Credential chooser dropdown
// ---------------------------------------------------------------------------

/**
 * Display a dropdown near the active login field allowing the user to
 * choose from multiple matching credentials.
 *
 * When `usernameOnly` is true the dropdown is anchored to the username
 * field and selecting a credential fills only the username.
 */
function showCredentialChooser(
  credentials: XKeyCredential[],
  usernameOnly: boolean = false,
  targetField?: HTMLInputElement | null,
): void {
  // Remove any existing chooser.
  removeChooser();

  // Prefer the captured field reference for anchoring — it was captured at
  // icon-injection time and avoids re-detection failures when the DOM mutates.
  let anchor: HTMLInputElement | null = null;
  if (targetField && targetField.isConnected) {
    anchor = targetField;
  } else {
    let forms = detectForms();
    if (forms.length === 0) {
      forms = detectUsernameOnlyForms();
    }
    if (forms.length === 0) return;
    const form = forms[0];
    anchor = usernameOnly ? form.usernameField : (form.passwordField ?? form.usernameField);
  }
  if (!anchor) return;
  const rect = anchor.getBoundingClientRect();

  const chooser = document.createElement('div');
  chooser.className = 'xkey-chooser';
  chooser.style.cssText = [
    `position: fixed`,
    `left: ${rect.left}px`,
    `top: ${rect.bottom + 4}px`,
    `min-width: ${Math.max(rect.width, 200)}px`,
    `max-width: 400px`,
    `background: white`,
    `border: 1px solid #ccc`,
    `border-radius: 8px`,
    `box-shadow: 0 4px 12px rgba(0,0,0,0.15)`,
    `z-index: 999999`,
    `font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`,
    `font-size: 14px`,
    `overflow: hidden`,
  ].join(';');

  // Header
  const header = document.createElement('div');
  header.style.cssText =
    'padding: 8px 14px; font-size: 11px; color: #999; text-transform: uppercase; letter-spacing: 0.5px; border-bottom: 1px solid #eee;';
  header.textContent = 'xKey Credentials';
  chooser.appendChild(header);

  for (const cred of credentials) {
    const item = document.createElement('div');
    item.style.cssText = [
      'padding: 10px 14px',
      'cursor: pointer',
      'display: flex',
      'flex-direction: column',
      'border-bottom: 1px solid #f0f0f0',
    ].join(';');

    const titleSpan = document.createElement('span');
    titleSpan.style.cssText = 'font-weight: 500; color: #1a1a1a;';
    titleSpan.textContent = cred.title || cred.username;

    const usernameSpan = document.createElement('span');
    usernameSpan.style.cssText = 'font-size: 12px; color: #666; margin-top: 2px;';
    usernameSpan.textContent = cred.username;

    item.appendChild(titleSpan);
    item.appendChild(usernameSpan);

    item.addEventListener('mouseenter', () => {
      item.style.background = '#f0f0f0';
    });
    item.addEventListener('mouseleave', () => {
      item.style.background = 'white';
    });
    item.addEventListener('click', () => {
      removeChooser();
      if (usernameOnly) {
        fillUsernameFromSearch(cred, targetField);
      } else {
        fillCredential(cred.id);
      }
    });

    chooser.appendChild(item);
  }

  document.body.appendChild(chooser);

  // Close on outside click (delayed to avoid immediate self-close).
  setTimeout(() => {
    document.addEventListener('click', outsideClickHandler);
    document.addEventListener('keydown', escKeyHandler);
  }, 0);
}

/**
 * Remove the credential chooser dropdown if present.
 */
function removeChooser(): void {
  const existing = document.querySelector('.xkey-chooser');
  if (existing) {
    existing.remove();
  }
  document.removeEventListener('click', outsideClickHandler);
  document.removeEventListener('keydown', escKeyHandler);
}

function outsideClickHandler(e: MouseEvent): void {
  const chooser = document.querySelector('.xkey-chooser');
  if (chooser && !chooser.contains(e.target as Node)) {
    removeChooser();
  }
}

function escKeyHandler(e: KeyboardEvent): void {
  if (e.key === 'Escape') {
    removeChooser();
  }
}

// ---------------------------------------------------------------------------
// Save-on-submit: detect new credentials and prompt to save
// ---------------------------------------------------------------------------

/** Auto-dismiss timeout for the save prompt in milliseconds. */
const SAVE_PROMPT_DISMISS_MS = 30000;

/** The background's answer to `save_credential` and `update_credential`. */
interface SaveResponse {
  type: string;
  success?: boolean;
  exists?: boolean;
  password_differs?: boolean;
  existing_id?: string;
  message?: string;
}

/** A submitted login that the user can save, or update in xKey. */
interface SaveOffer {
  /** The hostname the credentials were submitted to. */
  domain: string;
  username: string;
  /** Missing on a later page: the background then holds the password. */
  password?: string;
  /** The document title at submission time, suggested as the login's title. */
  pageTitle?: string;
  /** The stored login whose password differs; the prompt offers to update it. */
  existingID?: string;
  /** The offer that the background keeps for this tab. */
  offerID?: string;
  /** How long the prompt may stay, when that is less than usual. */
  expiresInMs?: number;
}

/** Tell the background that its offer for this tab has its answer. */
function dropOffer(offerID: string | undefined): void {
  if (!offerID) return;
  chrome.runtime.sendMessage({ type: 'drop_offer', offer_id: offerID }).catch((err) => {
    console.error('[xKey] Failed to drop the offer:', err);
  });
}

/** Send an accepted save or update, and tell the user when it is refused. */
async function sendSave(
  request: Record<string, string>,
  refusedTitle: string,
): Promise<SaveResponse | null> {
  let response: SaveResponse | undefined;
  try {
    response = await chrome.runtime.sendMessage(request);
  } catch (err) {
    console.error('[xKey] Failed to save credential:', err);
    showRefusal(refusedTitle, err);
    return null;
  }
  if (response?.type === 'save_result' && (response.success || response.exists)) {
    return response;
  }
  showRefusal(refusedTitle, response);
  return null;
}

/**
 * Show a fixed banner at the top of the page asking the user whether
 * they want to save the submitted credentials in xKey, or to update the
 * password of the login xKey already has.
 *
 * Uses Shadow DOM for style isolation (same pattern as the other hint
 * banners in this file).
 *
 * @param offer - What to ask the user about.
 */
function showSavePrompt(offer: SaveOffer): void {
  const { domain, username, password, existingID, offerID } = offer;
  // Only one save prompt at a time.
  if (document.getElementById('xkey-save-prompt')) return;

  const host = document.createElement('div');
  host.id = 'xkey-save-prompt';
  host.style.cssText =
    'position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:auto;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const card = document.createElement('div');
  card.style.cssText = [
    'background:#F0FDF4',
    'border:1px solid #86EFAC',
    'border-radius:8px',
    'padding:14px 16px',
    'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif',
    'max-width:320px',
    'box-shadow:0 4px 12px rgba(0,0,0,0.15)',
  ].join(';');

  const title = document.createElement('div');
  title.style.cssText = 'font-size:14px;font-weight:600;color:#166534;margin-bottom:6px;';
  title.textContent = existingID ? 'xKey: Update password?' : 'xKey: Save password?';

  const body = document.createElement('div');
  body.style.cssText = 'font-size:12px;color:#14532D;margin-bottom:10px;word-break:break-all;';
  body.textContent = existingID
    ? `xKey has another password for ${username} on ${domain}. Update it?`
    : `Save credentials for ${username} on ${domain}?`;

  const btnRow = document.createElement('div');
  btnRow.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;';

  function close() {
    clearTimeout(autoTimer);
    host.remove();
  }

  function dismiss() {
    close();
    dropOffer(offerID);
  }

  const saveBtn = document.createElement('button');
  saveBtn.style.cssText = [
    'padding:6px 14px',
    'background:#16A34A',
    'color:white',
    'border:none',
    'border-radius:5px',
    'font-size:12px',
    'font-weight:600',
    'cursor:pointer',
  ].join(';');
  saveBtn.textContent = existingID ? 'Update password' : 'Save';
  saveBtn.addEventListener('click', async () => {
    close();
    const refusedTitle = existingID ? 'xKey: Password not updated' : 'xKey: Password not saved';
    let request: Record<string, string>;
    if (password === undefined) {
      request = { type: 'accept_offer', offer_id: offerID ?? '' };
    } else {
      dropOffer(offerID);
      request = existingID
        ? { type: 'update_credential', id: existingID, domain, username, password }
        : { type: 'save_credential', domain, username, password, title: offer.pageTitle || domain };
    }
    const saved = await sendSave(request, refusedTitle);
    // The login was stored since the check, or under another spelling of the
    // username. A save never changes it, so ask.
    if (!existingID && saved?.password_differs && saved.existing_id) {
      showSavePrompt({ ...offer, existingID: saved.existing_id });
    }
  });

  const neverBtn = document.createElement('button');
  neverBtn.style.cssText = [
    'padding:6px 14px',
    'background:white',
    'color:#6B7280',
    'border:1px solid #D1D5DB',
    'border-radius:5px',
    'font-size:12px',
    'cursor:pointer',
  ].join(';');
  neverBtn.textContent = 'Never for this site';
  neverBtn.addEventListener('click', () => {
    dismiss();
    chrome.runtime
      .sendMessage({ type: 'ignore_domain', domain })
      .catch((err) => {
        console.error('[xKey] Failed to ignore domain:', err);
      });
  });

  const dismissBtn = document.createElement('button');
  dismissBtn.style.cssText = [
    'padding:6px 10px',
    'background:transparent',
    'color:#9CA3AF',
    'border:none',
    'font-size:12px',
    'cursor:pointer',
  ].join(';');
  dismissBtn.textContent = 'Dismiss';
  dismissBtn.addEventListener('click', dismiss);

  btnRow.append(saveBtn, neverBtn, dismissBtn);
  card.append(title, body, btnRow);
  shadow.appendChild(card);
  document.body.appendChild(host);

  const autoTimer = setTimeout(
    dismiss,
    Math.min(SAVE_PROMPT_DISMISS_MS, offer.expiresInMs ?? SAVE_PROMPT_DISMISS_MS),
  );
}

/**
 * Show the offer for a login that an earlier page of this site submitted in
 * this tab. A form post loads a new page, often before the check is done.
 */
async function showPendingOffer(): Promise<void> {
  let response:
    | {
        type: string;
        offer?: { id: string; domain: string; username: string; existing_id?: string; expires_in_ms: number };
      }
    | undefined;
  try {
    response = await chrome.runtime.sendMessage({ type: 'pending_offer' });
  } catch {
    return; // Background not reachable; the user did not ask for anything.
  }
  if (response?.type !== 'pending_offer' || !response.offer) return;
  showSavePrompt({
    domain: response.offer.domain,
    username: response.offer.username,
    existingID: response.offer.existing_id,
    offerID: response.offer.id,
    expiresInMs: response.offer.expires_in_ms,
  });
}

/**
 * Try to find the username and password field values in a submitted form.
 *
 * Returns null when no password field is found (non-login form).
 */
function captureFormCredentials(
  form: HTMLFormElement | null,
): { username: string; password: string } | null {
  // Require a password field — non-login forms are filtered out here.
  let passwordField: HTMLInputElement | null = null;
  let usernameField: HTMLInputElement | null = null;

  if (form) {
    const inputs = form.querySelectorAll<HTMLInputElement>('input');
    for (const input of inputs) {
      if (input.type === 'password' && isVisible(input)) {
        passwordField = input;
        continue;
      }
      if (!passwordField && !usernameField) {
        // Collect candidate username field (evaluated below).
        if (!isExcludedField(input) && !isTOTPField(input) && isVisible(input)) {
          usernameField = input;
        }
      }
    }
  } else {
    // SPA submit without a <form> — scan the whole page.
    const detectedForms = detectForms();
    if (detectedForms.length > 0) {
      passwordField = detectedForms[0].passwordField;
      usernameField = detectedForms[0].usernameField;
    }
  }

  if (!passwordField || !passwordField.value) return null;

  return {
    username: usernameField?.value ?? '',
    password: passwordField.value,
  };
}

/** True while a check runs: one submission raises up to three signals. */
let saveCheckRunning = false;

/**
 * Check whether xKey already has a credential for this domain + username,
 * then show a save prompt if it does not, or an update prompt if it has one
 * with another password.
 *
 * Sends a `check_credential` message to the background and waits for a
 * `check_result` response. Shows nothing when the check fails: the user did
 * not ask for anything yet.
 */
async function maybeOfferSave(
  domain: string,
  username: string,
  password: string,
  pageTitle: string,
): Promise<void> {
  if (saveCheckRunning) return;
  saveCheckRunning = true;

  let response:
    | { type: string; exists?: boolean; password_differs?: boolean; existing_id?: string; offer_id?: string }
    | undefined;
  try {
    response = await chrome.runtime.sendMessage({
      type: 'check_credential',
      domain,
      username,
      password,
    });
  } catch {
    // Background not reachable — don't block the user, silently skip.
    return;
  } finally {
    saveCheckRunning = false;
  }

  if (!response || response.type !== 'check_result') return;
  const offer = { domain, username, password, pageTitle, offerID: response.offer_id };
  if (!response.exists) {
    showSavePrompt(offer);
  } else if (response.password_differs && response.existing_id) {
    showSavePrompt({ ...offer, existingID: response.existing_id });
  }
}

/**
 * Register capture-phase listeners on the document to detect form
 * submissions (both native <form> submits and SPA button/Enter triggers).
 *
 * Three signal sources are monitored:
 *  1. `submit` events on forms that contain a password field.
 *  2. Click events on submit buttons inside a login form.
 *  3. Enter keypress on password fields.
 *
 * All three paths call `maybeOfferSave` with the captured values.
 */
function monitorFormSubmissions(): void {
  const domain = window.location.hostname;

  // --- Signal 1: native form submit ---
  document.addEventListener(
    'submit',
    (e: Event) => {
      const form = e.target instanceof HTMLFormElement ? e.target : null;
      const creds = captureFormCredentials(form);
      if (!creds) return;
      maybeOfferSave(domain, creds.username, creds.password, document.title).catch(
        (err) => void console.error('[xKey] maybeOfferSave error:', err),
      );
    },
    true, // capture phase so we run before the page's own handlers
  );

  // --- Signal 2: click on a submit button inside a login form ---
  document.addEventListener(
    'click',
    (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target) return;

      // Must be a button or role="button" inside a <form> with a password field.
      const btn = target.closest<HTMLElement>('button, [role="button"], input[type="submit"]');
      if (!btn) return;

      const form = btn.closest<HTMLFormElement>('form');
      if (!form || !form.querySelector('input[type="password"]')) return;

      // Only trigger on visually submit-like buttons.
      if (!hasLoginButton(form)) return;

      const creds = captureFormCredentials(form);
      if (!creds) return;

      maybeOfferSave(domain, creds.username, creds.password, document.title).catch(
        (err) => void console.error('[xKey] maybeOfferSave error:', err),
      );
    },
    true,
  );

  // --- Signal 3: Enter key on a password field ---
  document.addEventListener(
    'keydown',
    (e: KeyboardEvent) => {
      if (e.key !== 'Enter') return;
      const target = e.target as HTMLElement | null;
      if (!(target instanceof HTMLInputElement) || target.type !== 'password') return;

      const form = target.closest<HTMLFormElement>('form');
      const creds = captureFormCredentials(form);
      if (!creds) return;

      maybeOfferSave(domain, creds.username, creds.password, document.title).catch(
        (err) => void console.error('[xKey] maybeOfferSave error:', err),
      );
    },
    true,
  );
}

// ---------------------------------------------------------------------------
// Handle fill requests from popup
// ---------------------------------------------------------------------------

chrome.runtime.onMessage.addListener(
  (message: { type: string; data?: XKeyFillResult }, _sender, _sendResponse) => {
    if (message.type === 'fill_from_popup' && message.data) {
      const forms = detectForms();
      if (forms.length > 0) {
        const form = forms[0];
        if (form.usernameField && message.data.username) {
          setFieldValue(form.usernameField, message.data.username);
        }
        if (form.passwordField && message.data.password) {
          setFieldValue(form.passwordField, message.data.password);
        }
      }
    }
  },
);

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

/**
 * Scan the page for login forms (including username-only SPA steps)
 * and inject xKey icons. Also check for TOTP fields and attempt
 * auto-fill.
 */
function initialize(): void {
  const forms = detectForms();
  if (forms.length > 0) {
    injectFieldIcons(forms);
  } else {
    // No password field visible -- try username-only detection.
    const usernameOnlyForms = detectUsernameOnlyForms();
    if (usernameOnlyForms.length > 0) {
      injectFieldIcons(usernameOnlyForms);
    }
  }

  // Check for TOTP / MFA fields (commonly on a second page after login).
  // Inject icons instead of auto-filling — the user may want a different
  // auth method (e.g. Okta FastPass) instead of the OTP code.
  const totpForms = detectTOTPForms();
  if (totpForms.length > 0) {
    injectFieldIcons(totpForms);
  }

  // Monitor form submissions to offer saving new credentials.
  monitorFormSubmissions();

  // Offer to save what the page before this one submitted.
  void showPendingOffer();
}

// Run on DOM ready.
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initialize);
} else {
  initialize();
}

// ---------------------------------------------------------------------------
// Debounced MutationObserver for SPA page changes
// ---------------------------------------------------------------------------

/** Timer handle for the debounced observer callback. */
let observerDebounceTimer: ReturnType<typeof setTimeout> | null = null;

/** Debounce interval in milliseconds for the MutationObserver callback. */
const OBSERVER_DEBOUNCE_MS = 150;

/**
 * Called (debounced) whenever the DOM mutates.
 *
 * 1. Detect password forms and inject icons (user clicks for fresh
 *    authenticated request with PIN prompt).
 * 2. If no password forms exist, detect username-only forms and inject
 *    icons on those.
 * 3. Detect TOTP fields for auto-fill.
 */
function onDOMMutation(): void {
  const forms = detectForms();
  if (forms.length > 0) {
    // Password field detected — inject the xKey icon. The user clicks
    // the icon to trigger a fresh authenticated request to xkey (with
    // PIN prompt) to retrieve the password.
    injectFieldIcons(forms);
  } else {
    // No password fields — try username-only detection for SPA
    // multi-step login flows (e.g. Okta, Microsoft, Google).
    const usernameOnlyForms = detectUsernameOnlyForms();
    if (usernameOnlyForms.length > 0) {
      injectFieldIcons(usernameOnlyForms);
    }
  }

  // TOTP / MFA — inject icons (user clicks to fill, not auto-fill).
  const totpForms = detectTOTPForms();
  if (totpForms.length > 0) {
    injectFieldIcons(totpForms);
  }
}

// Re-detect on dynamic page changes (SPAs, lazy-loaded forms).
const observer = new MutationObserver(() => {
  if (observerDebounceTimer !== null) {
    clearTimeout(observerDebounceTimer);
  }
  observerDebounceTimer = setTimeout(() => {
    observerDebounceTimer = null;
    onDOMMutation();
  }, OBSERVER_DEBOUNCE_MS);
});

// Start observing once the body is available.
const observeTarget = document.body || document.documentElement;
if (observeTarget) {
  observer.observe(observeTarget, {
    childList: true,
    subtree: true,
  });
}

// ---------------------------------------------------------------------------
// Password-vault bridge (the web console's key-factor unlock)
// ---------------------------------------------------------------------------
//
// The console page talks to the extension with window.postMessage, tagged
// source "xkms-console"; replies are tagged "xkey-extension" and posted only
// to this page's own origin. The page can ask two things: whether the
// extension is here (ping), and to unlock the vault with a key factor. The
// unlock request goes to the background worker, which attaches the
// browser-attributed origin -- not anything the page wrote -- and asks xKey,
// which refuses any page that is not the console and asks the user first.
// The answer carries no secret: xKey unlocks the vault itself.

interface ConsoleVaultMessage {
  source: 'xkms-console';
  type: 'xkey-ping' | 'xkey-vault-unlock';
  requestId: string;
  fingerprints?: unknown;
}

function replyToConsole(message: Record<string, unknown>): void {
  window.postMessage({ source: 'xkey-extension', ...message }, window.location.origin);
}

window.addEventListener('message', (event: MessageEvent) => {
  if (event.source !== window || event.origin !== window.location.origin) return;
  const data = event.data as Partial<ConsoleVaultMessage> | null;
  if (!data || data.source !== 'xkms-console' || typeof data.requestId !== 'string') return;

  if (data.type === 'xkey-ping') {
    replyToConsole({ type: 'xkey-pong', requestId: data.requestId });
    return;
  }
  if (data.type !== 'xkey-vault-unlock') return;

  const requestId = data.requestId;
  chrome.runtime
    .sendMessage({ type: 'vault_unlock_key_factor', fingerprints: data.fingerprints })
    .then((response: { type?: string; unlocked?: boolean; error?: string; message?: string; required?: boolean }) => {
      if (response?.type === 'vault_unlock_result') {
        replyToConsole({ type: 'xkey-vault-unlock-result', requestId, unlocked: response.unlocked === true, error: response.error });
      } else if (response?.type === 'pairing_status') {
        replyToConsole({ type: 'xkey-vault-unlock-result', requestId, unlocked: false, error: 'Pair the xKey extension with the xKey app first (open the extension popup).' });
      } else {
        replyToConsole({ type: 'xkey-vault-unlock-result', requestId, unlocked: false, error: response?.message || 'The xKey extension could not reach xKey.' });
      }
    })
    .catch((err: unknown) => {
      replyToConsole({ type: 'xkey-vault-unlock-result', requestId, unlocked: false, error: err instanceof Error ? err.message : String(err) });
    });
});
