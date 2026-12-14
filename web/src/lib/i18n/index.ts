import { en, fa, messages } from "./messages";

export type Locale = "en" | "fa";

export const DEFAULT_LOCALE: Locale = "en";

export const STORAGE_KEY = "apadana-locale";

export const SUB_STORAGE_KEY = "apadana-sub-locale";

export const SUB_DEFAULT_HINT_KEY = "apadana-sub-default-locale";

export { messages };

type PluralShape = { one: string; other: string };
type IsPluralShape<T> = T extends PluralShape ? true : false;

export type MessageKey<T = typeof en, Prefix extends string = ""> = T extends string
  ? Prefix
  : IsPluralShape<T> extends true
    ? Prefix
    : T extends Record<string, unknown>
      ? {
          [K in keyof T & string]: MessageKey<T[K], Prefix extends "" ? K : `${Prefix}.${K}`>;
        }[keyof T & string]
      : never;

type Vars = Record<string, string | number> & { count?: number };

function isPluralMessage(value: unknown): value is PluralShape {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as PluralShape).one === "string" &&
    typeof (value as PluralShape).other === "string"
  );
}

function resolveKeyPath(catalog: Record<string, unknown>, key: string): unknown {
  let node: unknown = catalog;
  for (const part of key.split(".")) {
    if (typeof node !== "object" || node === null) return undefined;
    node = (node as Record<string, unknown>)[part];
  }
  return node;
}

function interpolate(template: string, vars?: Vars): string {
  if (!vars) return template;
  return template.replace(/\{\{\s*(\w+)\s*\}\}/g, (match, name: string) =>
    name in vars ? String(vars[name]) : match,
  );
}

export function hasStoredLocale(): boolean {
  if (typeof window === "undefined") return false;
  const raw = window.localStorage.getItem(STORAGE_KEY);
  return raw === "en" || raw === "fa";
}

export function getStoredLocale(): Locale {
  if (typeof window === "undefined") return DEFAULT_LOCALE;
  const raw = window.localStorage.getItem(STORAGE_KEY);
  return raw === "en" || raw === "fa" ? raw : DEFAULT_LOCALE;
}

export function storeLocale(locale: Locale): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(STORAGE_KEY, locale);
}

function readLocaleKey(key: string): Locale | null {
  if (typeof window === "undefined") return null;
  const raw = window.localStorage.getItem(key);
  return raw === "en" || raw === "fa" ? raw : null;
}

export function readResellerLocale(id: number): Locale | null {
  return readLocaleKey('apadana-reseller-locale:' + id);
}

export function storeResellerLocale(id: number, locale: Locale): void {
  if (typeof window !== "undefined") window.localStorage.setItem('apadana-reseller-locale:' + id, locale);
}

export function hasStoredSubLocale(): boolean {
  return readLocaleKey(SUB_STORAGE_KEY) != null;
}

export function getStoredSubLocale(): Locale {
  return readLocaleKey(SUB_STORAGE_KEY) ?? DEFAULT_LOCALE;
}

export function storeSubLocale(locale: Locale): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(SUB_STORAGE_KEY, locale);
}

export function getStoredSubDefaultHint(): Locale | null {
  return readLocaleKey(SUB_DEFAULT_HINT_KEY);
}

export function storeSubDefaultHint(locale: Locale): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(SUB_DEFAULT_HINT_KEY, locale);
}


export function t(locale: Locale, key: string, vars?: Vars): string;
export function t(locale: Locale, section: string, key: string): string;
export function t(locale: Locale, keyOrSection: string, varsOrKey?: Vars | string): string {
  const key = typeof varsOrKey === "string" ? `${keyOrSection}.${varsOrKey}` : keyOrSection;
  const vars = typeof varsOrKey === "string" ? undefined : varsOrKey;

  const value = resolveKeyPath(messages[locale], key) ?? resolveKeyPath(messages.en, key);

  if (isPluralMessage(value)) {
    const form = vars?.count === 1 ? value.one : value.other;
    return interpolate(form, vars);
  }

  if (typeof value === "string") {
    return interpolate(value, vars);
  }

  return key;
}

export const translate = t;

export { en, fa };
