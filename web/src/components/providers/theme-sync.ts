"use client";

import { settingsApi, resellersApi } from "@/lib/api/endpoints";
import { getStoredAdmin, hasSession } from "@/lib/auth/session";
import { currentActorCacheKey } from "@/lib/auth/query-cache";
import { isSubscriptionUiMode } from "@/lib/ui-mode";
import type { AdminThemePublic, AdminThemeUpdate } from "@/types/api";
import {
  applyThemePack,
  exportThemePack,
  paintThemeColors,
  readAccent2Color,
  readAccentColor,
  readMutedTextColor,
  readPrimaryTextColor,
  THEME_PACK_KIND,
  THEME_PACK_VERSION,
  withThemePersistSuppressed,
  type ThemePack,
} from "@/components/providers/theme-fx";

function isResellerChrome(): boolean {
  return getStoredAdmin()?.role === "reseller";
}

let packWriteTail: Promise<void> = Promise.resolve();

function enqueuePackWrite(write: () => Promise<AdminThemePublic>): Promise<AdminThemePublic> {
  const expectedActor = currentActorCacheKey();
  const pending = packWriteTail.then(() => {
    if (currentActorCacheKey() !== expectedActor) throw new Error("theme actor changed");
    return write();
  });
  packWriteTail = pending.then(() => undefined, () => undefined);
  return pending;
}

function persistThemePack(payload: AdminThemeUpdate) {
  const write = isResellerChrome()
    ? () => resellersApi.updatePanelTheme(payload)
    : () => settingsApi.updateTheme(payload);
  return enqueuePackWrite(write);
}

function persistThemeReset() {
  const write = isResellerChrome()
    ? () => resellersApi.resetPanelTheme()
    : () => settingsApi.resetTheme();
  return enqueuePackWrite(write);
}

const SYNCED_PREFIX = "apadana-theme-synced";
const ACTOR_KEY = "apadana-theme-actor";

function storageGet(key: string): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function storageSet(key: string, value: string | null) {
  if (typeof window === "undefined") return;
  try {
    if (value) window.localStorage.setItem(key, value);
    else window.localStorage.removeItem(key);
  } catch {
  }
}

function syncedKey(actor: string): string {
  return `${SYNCED_PREFIX}:${actor}`;
}

function markSynced(actor = currentActorCacheKey()) {
  storageSet(syncedKey(actor), "1");
  storageSet(SYNCED_PREFIX, "1");
  storageSet(ACTOR_KEY, actor);
}

function themeUpdatePayload(): AdminThemeUpdate {
  const pack = exportThemePack();
  return {
    kind: THEME_PACK_KIND,
    version: THEME_PACK_VERSION,
    light: pack.light ?? {},
    dark: pack.dark ?? {},
  };
}

function isDefaultPublicTheme(theme: AdminThemePublic): boolean {
  for (const pack of [theme.light, theme.dark]) {
    if (!pack) continue;
    if (pack.textPrimary || pack.textMuted || pack.accent || pack.accentGradient) return false;
  }
  return true;
}

function hasLocalThemeCustomizations(): boolean {
  for (const mode of ["light", "dark"] as const) {
    if (readPrimaryTextColor(mode) || readMutedTextColor(mode) || readAccentColor(mode) || readAccent2Color(mode)) {
      return true;
    }
  }
  return false;
}

async function applyPublicTheme(theme: AdminThemePublic) {
  withThemePersistSuppressed(() => applyThemePack({
    kind: THEME_PACK_KIND, version: THEME_PACK_VERSION, light: theme.light, dark: theme.dark,
  }));
  paintThemeColors();
}

async function pushLocalThemeToServer() {
  await persistThemePack(themeUpdatePayload());
}

let packTimer: ReturnType<typeof setTimeout> | null = null;
let persistErrorHandler: ((error: unknown) => void) | null = null;

export function setThemePersistErrorHandler(handler: ((error: unknown) => void) | null) {
  persistErrorHandler = handler;
}

export function scheduleThemePackPersist() {
  if (typeof window === "undefined" || isSubscriptionUiMode()) return;
  if (packTimer) clearTimeout(packTimer);
  packTimer = setTimeout(() => {
    packTimer = null;
    void flushThemePackPersist();
  }, 500);
}

function cancelScheduledPackPersist() {
  if (!packTimer) return;
  clearTimeout(packTimer);
  packTimer = null;
}

async function flushThemePackPersist() {
  cancelScheduledPackPersist();
  if (!hasSession()) return;
  try {
    await persistThemePack(themeUpdatePayload());
    markSynced();
  } catch (error) {
    persistErrorHandler?.(error);
  }
}

export async function resetThemeOnPanel() {
  cancelScheduledPackPersist();
  if (!hasSession()) {
    throw new Error("no session");
  }
  const theme = await persistThemeReset();
  await applyPublicTheme(theme);
  markSynced();
}

export async function importThemePackToPanel(pack: ThemePack) {
  withThemePersistSuppressed(() => applyThemePack(pack));
  await flushThemePackPersist();
}

let syncInFlight: Promise<void> | null = null;
let syncActor: string | null = null;

async function runSync(expectedActor: string): Promise<void> {
  let theme: AdminThemePublic | undefined;
  try {
    const response = await fetch("/api/v1/settings/panel/public", {
      cache: "no-store",
      credentials: "include",
      signal: "timeout" in AbortSignal ? AbortSignal.timeout(8000) : undefined,
    });
    if (!response.ok) return;
    const data = (await response.json()) as { theme?: AdminThemePublic };
    theme = data.theme;
  } catch {
    return;
  }
  if (!theme || theme.kind !== THEME_PACK_KIND || theme.version !== THEME_PACK_VERSION) return;
  if (currentActorCacheKey() !== expectedActor) return;

  const previousActor = storageGet(ACTOR_KEY);
  const actorChanged = Boolean(previousActor && previousActor !== expectedActor);

  const firstRun = storageGet(syncedKey(expectedActor)) !== "1" && storageGet(SYNCED_PREFIX) !== "1";
  const pendingMigration =
    !actorChanged &&
    !isResellerChrome() &&
    firstRun &&
    isDefaultPublicTheme(theme) &&
    hasLocalThemeCustomizations();
  if (pendingMigration) {
    if (hasSession()) {
      try {
        await pushLocalThemeToServer();
        if (currentActorCacheKey() !== expectedActor) return;
        markSynced(expectedActor);
        return;
      } catch {
      }
    }
    paintThemeColors();
    return;
  }

  if (currentActorCacheKey() !== expectedActor) return;
  await applyPublicTheme(theme);
  if (currentActorCacheKey() !== expectedActor) return;
  markSynced(expectedActor);
}

export function syncThemeFromServer(): Promise<void> {
  if (typeof window === "undefined" || isSubscriptionUiMode()) return Promise.resolve();
  const actor = currentActorCacheKey();
  if (syncInFlight && syncActor === actor) return syncInFlight;
  syncActor = actor;
  const pending = runSync(actor).finally(() => {
    if (syncActor === actor) {
      syncInFlight = null;
      syncActor = null;
    }
  });
  syncInFlight = pending;
  return pending;
}
