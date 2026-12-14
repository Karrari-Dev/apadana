"use client";

import { createContext, useContext, useEffect, useLayoutEffect, useMemo, useState } from "react";
import { usePathname } from "next/navigation";
import { DirectionProvider } from "@radix-ui/react-direction";
import {
  DEFAULT_LOCALE,
  getStoredLocale,
  getStoredSubDefaultHint,
  readResellerLocale,
  storeResellerLocale,
  getStoredSubLocale,
  hasStoredLocale,
  hasStoredSubLocale,
  storeLocale,
  storeSubDefaultHint,
  storeSubLocale,
  t,
  type Locale,
} from "@/lib/i18n";
import { isSubscriptionLocaleSurface, readCachedSubscriptionPrefix } from "@/lib/subscription-path";
import { isSubscriptionUiMode } from "@/lib/ui-mode";

type TranslateVars = Record<string, string | number>;

interface I18nContextValue {
  locale: Locale;
  setLocale: (locale: Locale) => void;

  t: (key: string, varsOrKey?: TranslateVars | string) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

function initialLocale(subSurface: boolean): Locale {
  if (subSurface) {
    if (hasStoredSubLocale()) return getStoredSubLocale();
    return getStoredSubDefaultHint() ?? DEFAULT_LOCALE;
  }
  return hasStoredLocale() ? getStoredLocale() : DEFAULT_LOCALE;
}

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const subSurface =
    isSubscriptionUiMode() ||
    isSubscriptionLocaleSurface(pathname, readCachedSubscriptionPrefix());
  const [locale, setLocaleState] = useState<Locale>(() => initialLocale(subSurface));

  useLayoutEffect(() => {
    setLocaleState(initialLocale(subSurface));
  }, [subSurface]);

  useEffect(() => {
    let cancelled = false;
    if (subSurface) {
      if (hasStoredSubLocale()) {
        setLocaleState(getStoredSubLocale());
        return;
      }
      void fetch("/api/v1/settings/panel/subscription/public", { cache: "no-store" })
        .then((response) => (response.ok ? response.json() : null))
        .then((data: { default_locale?: string } | null) => {
          if (cancelled) return;
          if (hasStoredSubLocale()) {
            setLocaleState(getStoredSubLocale());
            return;
          }
          const fromServer = data?.default_locale;
          if (fromServer === "en" || fromServer === "fa") {
            storeSubDefaultHint(fromServer);
            setLocaleState(fromServer);
          }
        })
        .catch(() => undefined);
      return () => {
        cancelled = true;
      };
    }
    if (hasStoredLocale()) {
      setLocaleState(getStoredLocale());
      return;
    }
    void fetch("/api/v1/settings/panel/public", { cache: "no-store" })
      .then((response) => (response.ok ? response.json() : null))
        .then((data: { default_locale?: string } | null) => {
          if (cancelled) return;
          if (hasStoredLocale()) {
            setLocaleState(getStoredLocale());
            return;
          }
          const fromServer = data?.default_locale;
          const next: Locale =
            fromServer === "en" || fromServer === "fa" ? fromServer : DEFAULT_LOCALE;
          storeLocale(next);
          setLocaleState(next);
        })
      .catch(() => {
        if (!cancelled) setLocaleState(DEFAULT_LOCALE);
      });
    return () => {
      cancelled = true;
    };
  }, [subSurface]);

  useEffect(() => {
    const root = document.documentElement;
    if (root.dataset?.resellerPanelLocale) return;
    root.lang = locale;
    root.dir = locale === "fa" ? "rtl" : "ltr";
  }, [locale]);

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      setLocale: (next: Locale) => {
        if (subSurface) storeSubLocale(next);
        else storeLocale(next);
        setLocaleState(next);
        document.documentElement.lang = next;
        document.documentElement.dir = next === "fa" ? "rtl" : "ltr";
      },
      t: (key, varsOrKey) =>
        typeof varsOrKey === "string" ? t(locale, key, varsOrKey) : t(locale, key, varsOrKey),
    }),
    [locale, subSurface],
  );

  return (
    <I18nContext.Provider value={value}>
      <DirectionProvider dir={locale === "fa" ? "rtl" : "ltr"}>{children}</DirectionProvider>
    </I18nContext.Provider>
  );
}

export function ResellerLocaleProvider({ id, children }: { id: number; children: React.ReactNode }) {
  const { locale: fallback } = useI18n();
  const [stored, setStored] = useState<Locale | null>(() => readResellerLocale(id));
  const locale = stored ?? fallback;
  const direction = locale === "fa" ? "rtl" : "ltr";

  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.resellerPanelLocale = locale;
    root.lang = locale;
    root.dir = direction;
    return () => {
      delete root.dataset.resellerPanelLocale;
      root.lang = fallback;
      root.dir = fallback === "fa" ? "rtl" : "ltr";
    };
  }, [direction, fallback, locale]);

  const value = useMemo<I18nContextValue>(() => ({
    locale,
    setLocale: (next) => {
      storeResellerLocale(id, next);
      setStored(next);
    },
    t: (key, varsOrKey) =>
      typeof varsOrKey === "string" ? t(locale, key, varsOrKey) : t(locale, key, varsOrKey),
  }), [id, locale]);

  return (
    <I18nContext.Provider value={value}>
      <DirectionProvider dir={direction}>{children}</DirectionProvider>
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within I18nProvider");
  }
  return ctx;
}
