

export type ThemeMode = "light" | "dark";

const HEX = /^#[0-9a-fA-F]{6}$/;

const INK_LIGHT = "#1a2130";
const INK_DARK = "#ffffff";
const PAPER = "#ffffff";

export function isHexColor(value: string): boolean {
  return HEX.test(value);
}

function hexChannel(hex: string, shift: number): number {
  return Number.parseInt(hex.slice(shift, shift + 2), 16);
}

export function hexLuminance(hex: string): number {
  if (!isHexColor(hex)) return 0;
  const toLin = (value: number) => {
    const c = value / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLin(hexChannel(hex, 1)) + 0.7152 * toLin(hexChannel(hex, 3)) + 0.0722 * toLin(hexChannel(hex, 5));
}

function contrastRatio(a: number, b: number): number {
  const hi = Math.max(a, b);
  const lo = Math.min(a, b);
  return (hi + 0.05) / (lo + 0.05);
}

export function contrastForeground(accent: string): string {
  const fill = hexLuminance(accent);
  return contrastRatio(fill, hexLuminance(INK_LIGHT)) >= contrastRatio(fill, hexLuminance(PAPER))
    ? INK_LIGHT
    : PAPER;
}

export function contrastOnSurface(accent: string, dark: boolean): string {
  const surface = dark ? 0.03 : 0.86;
  if (contrastRatio(hexLuminance(accent), surface) >= 3.2) return accent;
  return dark ? INK_DARK : INK_LIGHT;
}

function root(): HTMLElement | null {
  return typeof document === "undefined" ? null : document.documentElement;
}

export function currentThemeMode(): ThemeMode {
  if (typeof document === "undefined") return "light";
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
}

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

function keyed(prefix: string, mode: ThemeMode): string {
  return `${prefix}-${mode}`;
}

let persistDepth = 0;
let packPersistHook: (() => void) | null = null;

export function setThemePersistHooks(hooks: { onPackChanged?: () => void } | null) {
  packPersistHook = hooks?.onPackChanged ?? null;
}

export function withThemePersistSuppressed<T>(fn: () => T): T {
  persistDepth += 1;
  try {
    return fn();
  } finally {
    persistDepth -= 1;
  }
}

function notePackChanged() {
  if (persistDepth > 0) return;
  packPersistHook?.();
}

function readHex(prefix: string, mode: ThemeMode): string | null {
  const raw = storageGet(keyed(prefix, mode));
  return raw && isHexColor(raw) ? raw : null;
}

const PRIMARY_VARS = [
  "--foreground",
  "--card-foreground",
  "--popover-foreground",
  "--sidebar-foreground",
  "--secondary-foreground",
  "--neo-text-override",
] as const;

const MUTED_VARS = ["--muted-foreground", "--dim", "--neo-muted-override"] as const;

const ACCENT_FILL_VARS = ["--accent", "--primary", "--neo-accent-override"] as const;

export function applyPrimaryTextColor(color: string | null) {
  const el = root();
  if (!el) return;
  if (color && isHexColor(color)) {
    for (const name of PRIMARY_VARS) el.style.setProperty(name, color);
    return;
  }
  for (const name of PRIMARY_VARS) el.style.removeProperty(name);
}

export function applyMutedTextColor(color: string | null) {
  const el = root();
  if (!el) return;
  if (color && isHexColor(color)) {
    for (const name of MUTED_VARS) el.style.setProperty(name, color);
    return;
  }
  for (const name of MUTED_VARS) el.style.removeProperty(name);
}

export function applyAccentColor(color: string | null) {
  const el = root();
  if (!el) return;
  el.style.removeProperty("--info");
  if (color && isHexColor(color)) {
    for (const name of ACCENT_FILL_VARS) el.style.setProperty(name, color);
    const onFill = contrastForeground(color);
    const onSurface = contrastOnSurface(color, currentThemeMode() === "dark");
    el.style.setProperty("--accent-foreground", onFill);
    el.style.setProperty("--primary-foreground", onFill);
    el.style.setProperty("--neo-on-accent-override", onFill);
    el.style.setProperty("--accent-text", onSurface);
    el.style.setProperty("--ring", onSurface);
    applyAccent2Color(readAccent2Color(currentThemeMode()));
    return;
  }
  for (const name of ACCENT_FILL_VARS) el.style.removeProperty(name);
  el.style.removeProperty("--accent-foreground");
  el.style.removeProperty("--primary-foreground");
  el.style.removeProperty("--neo-on-accent-override");
  el.style.removeProperty("--accent-text");
  el.style.removeProperty("--ring");
  applyAccent2Color(readAccent2Color(currentThemeMode()));
}

export function applyAccent2Color(color: string | null) {
  const el = root();
  if (!el) return;
  if (color && isHexColor(color)) {
    el.style.setProperty("--accent-2", color);
    el.style.setProperty("--neo-accent-2-override", color);
    return;
  }
  el.style.removeProperty("--accent-2");
  el.style.removeProperty("--neo-accent-2-override");
}

export function readPrimaryTextColor(mode: ThemeMode): string | null {
  return readHex("apadana-fg", mode);
}

export function readMutedTextColor(mode: ThemeMode): string | null {
  return readHex("apadana-muted", mode);
}

export function readAccentColor(mode: ThemeMode): string | null {
  return readHex("apadana-accent", mode);
}

export function readAccent2Color(mode: ThemeMode): string | null {
  return readHex("apadana-accent-2", mode);
}

export function writePrimaryTextColor(mode: ThemeMode, color: string | null) {
  storageSet(keyed("apadana-fg", mode), color && isHexColor(color) ? color : null);
  if (currentThemeMode() === mode) applyPrimaryTextColor(color);
  notePackChanged();
}

export function writeMutedTextColor(mode: ThemeMode, color: string | null) {
  storageSet(keyed("apadana-muted", mode), color && isHexColor(color) ? color : null);
  if (currentThemeMode() === mode) applyMutedTextColor(color);
  notePackChanged();
}

export function writeAccentColor(mode: ThemeMode, color: string | null) {
  storageSet(keyed("apadana-accent", mode), color && isHexColor(color) ? color : null);
  if (currentThemeMode() === mode) applyAccentColor(color);
  notePackChanged();
}

export function writeAccent2Color(mode: ThemeMode, color: string | null) {
  storageSet(keyed("apadana-accent-2", mode), color && isHexColor(color) ? color : null);
  if (currentThemeMode() === mode) applyAccent2Color(color);
  notePackChanged();
}

export function paintThemeColors(mode: ThemeMode = currentThemeMode()) {
  applyPrimaryTextColor(readPrimaryTextColor(mode));
  applyMutedTextColor(readMutedTextColor(mode));
  applyAccentColor(readAccentColor(mode));
}

function migrateLegacyColorKeys() {
  for (const mode of ["light", "dark"] as const) {
    const legacy = storageGet(`apadana-nav-text-${mode}`);
    if (legacy && isHexColor(legacy) && !readPrimaryTextColor(mode)) {
      storageSet(keyed("apadana-fg", mode), legacy);
    }
    storageSet(`apadana-nav-text-${mode}`, null);
  }
}

export async function hydrateThemeColors() {
  migrateLegacyColorKeys();
  paintThemeColors();
}

export const THEME_PACK_KIND = "apadana-theme";
export const THEME_PACK_VERSION = 1;

export type ThemeColorPack = {
  textPrimary?: string | null;
  textMuted?: string | null;
  accent?: string | null;
  accentGradient?: string | null;
};

export type ThemePack = {
  kind: typeof THEME_PACK_KIND;
  version: typeof THEME_PACK_VERSION;  light?: ThemeColorPack;
  dark?: ThemeColorPack;
};

function optionalHex(value: unknown, present: boolean): string | null | undefined {
  if (!present) return undefined;
  if (value === null) return null;
  if (typeof value === "string" && isHexColor(value)) return value;
  throw new Error("invalid-color");
}

function parseColorPack(raw: unknown): ThemeColorPack | undefined {
  if (raw === undefined) return undefined;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("invalid-colors");
  const row = raw as Record<string, unknown>;
  const next: ThemeColorPack = {};
  if ("textPrimary" in row) next.textPrimary = optionalHex(row.textPrimary, true);
  if ("textMuted" in row) next.textMuted = optionalHex(row.textMuted, true);
  if ("accent" in row) next.accent = optionalHex(row.accent, true);
  if ("accentGradient" in row) next.accentGradient = optionalHex(row.accentGradient, true);
  return next;
}

export function parseThemePack(raw: unknown): ThemePack {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("invalid");
  const row = raw as Record<string, unknown>;
  if (row.kind !== THEME_PACK_KIND) throw new Error("kind");
  if (row.version !== THEME_PACK_VERSION) throw new Error("version");
  const pack: ThemePack = { kind: THEME_PACK_KIND, version: THEME_PACK_VERSION };
  pack.light = parseColorPack(row.light);
  pack.dark = parseColorPack(row.dark);
  return pack;
}

function snapshotColors(mode: ThemeMode): ThemeColorPack {
  return {
    textPrimary: readPrimaryTextColor(mode),
    textMuted: readMutedTextColor(mode),
    accent: readAccentColor(mode),
    accentGradient: readAccent2Color(mode),
  };
}

export function exportThemePack(): ThemePack {
  return {
    kind: THEME_PACK_KIND,
    version: THEME_PACK_VERSION,    light: snapshotColors("light"),
    dark: snapshotColors("dark"),
  };
}

function applyColorPack(mode: ThemeMode, pack: ThemeColorPack | undefined) {
  if (!pack) return;
  if ("textPrimary" in pack) writePrimaryTextColor(mode, pack.textPrimary ?? null);
  if ("textMuted" in pack) writeMutedTextColor(mode, pack.textMuted ?? null);
  if ("accent" in pack) writeAccentColor(mode, pack.accent ?? null);
  if ("accentGradient" in pack) writeAccent2Color(mode, pack.accentGradient ?? null);
}

export function applyThemePack(pack: ThemePack) {
  applyColorPack("light", pack.light);
  applyColorPack("dark", pack.dark);
}
