"use client";

import { useEffect, useState } from "react";
import {
  DEFAULT_LOCALE,
  getStoredLocale,
  getStoredSubLocale,
  t,
  type Locale,
} from "@/lib/i18n";
import { knownAdminLoginPath } from "@/lib/panel-path";
import { isCustomerSubscriptionPath } from "@/lib/subscription-path";
import { isSubscriptionUiMode } from "@/lib/ui-mode";
import shellStyles from "@/components/layout/panel-shell.module.css";
import "./globals.css";

const IS_SUB_UI = process.env.APADANA_UI_MODE === "subscription";

function readCrashLocale(sub: boolean): Locale {
  if (typeof window === "undefined") return DEFAULT_LOCALE;
  return sub ? getStoredSubLocale() : getStoredLocale();
}

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const sub =
    IS_SUB_UI ||
    isSubscriptionUiMode() ||
    (typeof window !== "undefined" && isCustomerSubscriptionPath(window.location.pathname));
  const locale = readCrashLocale(sub);
  const dir = locale === "fa" ? "rtl" : "ltr";
  const [loginHref, setLoginHref] = useState<string | null>(null);
  useEffect(() => {
    if (!sub) setLoginHref(knownAdminLoginPath());
  }, [sub]);

  return (
    <html lang={locale} dir={dir}>
      <body className={`apd-neo-tokens ${shellStyles.root} m-0 grid app-fill-h place-items-center p-6 text-foreground`}>
        <div className={`enterprise-card ${shellStyles.dialog} w-full max-w-md px-8 py-10 text-center`}>
          {sub ? null : <p className="text-xs font-semibold tracking-[0.14em] text-muted-foreground">APADANA</p>}
          <h1 className="mt-3 text-xl font-semibold text-foreground">{t(locale, "errors.crashTitle")}</h1>
          <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
            {sub ? t(locale, "errors.crashSub") : t(locale, "errors.crashPanel")}
          </p>
          {error?.digest ? (
            <p className="mt-3 font-mono text-xs text-muted-foreground" dir="ltr">
              {error.digest}
            </p>
          ) : null}
          <div className="mt-6 flex flex-wrap justify-center gap-3">
            <button type="button" className="btn-liquid-primary inline-flex min-h-10 items-center justify-center rounded-[12px] px-5 py-2 text-sm font-semibold" onClick={() => reset()}>
              {t(locale, "common.tryAgain")}
            </button>
            {sub || !loginHref ? null : (
              <a href={loginHref} className="btn-liquid-outline inline-flex min-h-10 items-center justify-center rounded-[12px] px-5 py-2 text-sm font-semibold">
                {t(locale, "auth.signIn")}
              </a>
            )}
          </div>
        </div>
      </body>
    </html>
  );
}
