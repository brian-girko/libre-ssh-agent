// Optional KeePassHelper credential-sharing integration.
//
// The optional custom extension ID is stored in chrome.storage.local so it is
// available while the vault is locked. Passwords are never stored.

export const KEEPASS_HELPER_EXTENSION_IDS = {
  chrome: 'jgnfghanfbjmimbdmnjfofnbcgpkbegj',
  edge: 'bfmglfdehkodoiinbclgoppembjfgjkj',
  firefox: '{69ef9498-0139-43e4-97b8-942982ac9158}',
} as const;

export type KeepassBrowserFamily = 'chrome' | 'edge' | 'firefox' | 'opera';

export const APP_PREFERENCES_STORAGE_KEY = 'preferences';
export const MAX_KEEPASS_EXTENSION_ID_LENGTH = 128;
export const MAX_KEEPASS_AUTOMATION_KEY_LENGTH = 256;
const KEEPASS_KEY_ID_PATTERN = /^[a-zA-Z0-9-]{1,64}$/;

export interface AppPreferences {
  version: 1;
  keepassHelperExtensionId: string | null;
  autoLockEnabled: boolean;
}

export function defaultAppPreferences(): AppPreferences {
  return { version: 1, keepassHelperExtensionId: null, autoLockEnabled: false };
}

// KeePassHelper stores only a hash of this value, scoped to the requesting
// extension ID. Empty or invalid values make it fall back to href/instruction.
export function cleanKeepassAutomationKey(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  if (!value || value.length > MAX_KEEPASS_AUTOMATION_KEY_LENGTH) return null;
  return value;
}

// Stable per logical credential: one for the vault master password and one for
// each SSH key id. Renames preserve it; key ids are never reused, so a
// re-imported key starts a new KeePassHelper automation.
export function buildKeepassAutomationKey(target: 'master' | 'key', keyId?: string): string | null {
  if (target === 'master') return 'libre-ssh-agent:master';
  if (target !== 'key' || typeof keyId !== 'string' || !KEEPASS_KEY_ID_PATTERN.test(keyId)) return null;
  return `libre-ssh-agent:key:${keyId}`;
}

export function detectBrowserFamily(userAgent: string): KeepassBrowserFamily {
  if (/Edg\//i.test(userAgent)) return 'edge';
  if (/Firefox\//i.test(userAgent)) return 'firefox';
  if (/OPR\//i.test(userAgent)) return 'opera';
  return 'chrome';
}

// Chrome Web Store extensions work in Chromium-based browsers that use the
// same extension ID (including Brave and Vivaldi). Opera's KeePassHelper
// listing is an older build without credential sharing, so it has no usable
// default and requires a custom ID.
export function defaultKeePassHelperId(userAgent: string): string | null {
  const family = detectBrowserFamily(userAgent);
  if (family === 'opera') return null;
  return KEEPASS_HELPER_EXTENSION_IDS[family];
}

export function isValidKeepassHelperId(value: string): boolean {
  return /^[a-p]{32}$/.test(value) ||
    /^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/i.test(value);
}

export type CustomKeepassIdResult =
  | { ok: true; value: string | null }
  | { ok: false; message: string };

// Blank means "use the browser default". Chromium IDs are normalized to
// lowercase; Firefox add-on IDs keep their canonical brace form.
export function normalizeCustomKeepassHelperId(value: unknown): CustomKeepassIdResult {
  if (value === null || value === undefined) return { ok: true, value: null };
  if (typeof value !== 'string') {
    return { ok: false, message: 'Enter a valid KeePassHelper extension ID or leave it blank.' };
  }
  const trimmed = value.trim();
  if (!trimmed) return { ok: true, value: null };
  if (trimmed.length > MAX_KEEPASS_EXTENSION_ID_LENGTH) {
    return { ok: false, message: 'The custom extension ID is too long.' };
  }
  const candidate = /^[a-pA-P]{32}$/.test(trimmed) ? trimmed.toLowerCase() : trimmed;
  if (!isValidKeepassHelperId(candidate)) {
    return {
      ok: false,
      message: 'Enter a Chromium extension ID (32 letters a–p), a Firefox add-on ID such as {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}, or leave blank to use the browser default.',
    };
  }
  return { ok: true, value: candidate };
}

export function resolveKeePassHelperId(customId: string | null, userAgent: string): string | null {
  const validCustom = normalizeCustomKeepassHelperId(customId);
  if (validCustom.ok && validCustom.value) return validCustom.value;
  return defaultKeePassHelperId(userAgent);
}

export function parseAppPreferences(value: unknown): AppPreferences {
  const prefs = defaultAppPreferences();
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return prefs;
  const raw = value as Record<string, unknown>;
  const custom = normalizeCustomKeepassHelperId(raw.keepassHelperExtensionId);
  prefs.keepassHelperExtensionId = custom.ok ? custom.value : null;
  prefs.autoLockEnabled = raw.autoLockEnabled === true;
  return prefs;
}
