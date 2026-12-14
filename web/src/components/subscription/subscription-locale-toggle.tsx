"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";

export function SubscriptionLocaleToggle() {
  const { t, locale, setLocale } = useI18n();

  return (
    <Button type="button" variant="outline" size="icon" data-panel-icon-button data-subscription-locale-toggle
      onClick={() => setLocale(locale === "fa" ? "en" : "fa")}
      aria-label={t("subscription.languageGroup")}
      title={t(locale === "fa" ? "subscription.languageEn" : "subscription.languageFa")}>
      <span dir="ltr" className="text-xs font-semibold">{locale === "fa" ? "فا" : "EN"}</span>
    </Button>
  );
}
