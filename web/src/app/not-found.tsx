"use client";

import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { isSubscriptionUiMode } from "@/lib/ui-mode";
import { isCustomerSubscriptionPath } from "@/lib/subscription-path";
import { knownAdminLoginPath } from "@/lib/panel-path";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import shellStyles from "@/components/layout/panel-shell.module.css";

const IS_SUB_UI = process.env.APADANA_UI_MODE === "subscription";

export default function NotFound() {
  const pathname = usePathname();
  const { t } = useI18n();
  const [loginHref, setLoginHref] = useState<string | null>(null);
  const sub = IS_SUB_UI || isSubscriptionUiMode() || isCustomerSubscriptionPath(pathname);
  const method =
    typeof window !== "undefined" &&
    (window as Window & { __APADANA_HTTP_STATUS__?: number }).__APADANA_HTTP_STATUS__ === 405;

  useEffect(() => {
    if (!sub) setLoginHref(knownAdminLoginPath());
  }, [sub]);

  return (
    <main className={`apd-neo-tokens ${shellStyles.root} grid app-fill-h place-items-center px-6 py-12 text-center`}>
      <div className={`enterprise-card ${shellStyles.dialog} w-full max-w-md px-8 py-10`}>
        {sub ? null : <p className="text-xs font-semibold tracking-[0.14em] text-muted-foreground">APADANA</p>}
        <h1 className="mt-3 text-xl font-semibold text-foreground">{t(method ? "errors.methodTitle" : "errors.missingTitle")}</h1>
        {sub ? null : <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{t("errors.missingBody")}</p>}
        {!sub && loginHref ? (
          <Button asChild className="mt-6">
            <a href={loginHref}>{t("auth.signIn")}</a>
          </Button>
        ) : null}
      </div>
    </main>
  );
}
