"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { DropdownSelect } from "@/components/ui/dropdown-select";

export function ResellerLanguageCard() {
  const { locale, setLocale, t } = useI18n();
  const label = t("settings.language");
  return (
    <Card className="enterprise-card overflow-visible">
      <CardHeader className="pb-3">
        <CardTitle className="text-base">{label}</CardTitle>
        <CardDescription>{t("settings.resellerLanguageHint")}</CardDescription>
      </CardHeader>
      <CardContent className="overflow-visible">
        <div className="max-w-sm">
          <DropdownSelect
            aria-label={label}
            value={locale}
            onValueChange={(value) => { if (value === "fa" || value === "en") setLocale(value); }}
            options={[
              { value: "fa", label: t("settings.languageFa") },
              { value: "en", label: t("settings.languageEn") },
            ]}
          />
        </div>
      </CardContent>
    </Card>
  );
}
