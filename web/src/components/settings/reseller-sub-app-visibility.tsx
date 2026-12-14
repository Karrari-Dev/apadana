"use client";

import { useId } from "react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { SubscriptionAppLinks, SubscriptionAppPlatform, SubscriptionAppVisibility } from "@/types/api";

export function ResellerSubAppVisibility({ value, protocols, platforms, disabled, dirty, onChange, onSave }: {
  value: SubscriptionAppVisibility;
  protocols: readonly (keyof SubscriptionAppLinks)[];
  platforms: readonly SubscriptionAppPlatform[];
  disabled: boolean;
  dirty: boolean;
  onChange: (value: SubscriptionAppVisibility) => void;
  onSave: () => void;
}) {
  const { t } = useI18n();
  const id = useId();

  function toggle(protocol: keyof SubscriptionAppLinks, platform: SubscriptionAppPlatform, hidden: boolean) {
    const next = { ...value };
    const platforms = { ...next[protocol] };
    if (hidden) platforms[platform] = true;
    else delete platforms[platform];
    if (Object.keys(platforms).length > 0) next[protocol] = platforms;
    else delete next[protocol];
    onChange(next);
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("settings.subAppVisibilityTitle")}</CardTitle>
        <CardDescription>{t("settings.subAppVisibilityHint")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          {protocols.map((protocol) => (
            <fieldset key={protocol} className="min-w-0 rounded-lg border border-border p-3">
              <legend className="px-1 text-sm font-medium">{t(`settings.subAppProtocol.${protocol}`)}</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {platforms.map((platform) => {
                  const input = `${id}-${protocol}-${platform}`;
                  return (
                    <div className="flex min-h-8 items-center gap-2" key={platform}>
                      <Checkbox id={input} checked={value[protocol]?.[platform] === true} disabled={disabled}
                        onCheckedChange={(checked) => toggle(protocol, platform, checked === true)} />
                      <Label htmlFor={input} className="text-xs">{t(`settings.subAppPlatform.${platform}`)}</Label>
                    </div>
                  );
                })}
              </div>
            </fieldset>
          ))}
        </div>
        <Button type="button" disabled={disabled || !dirty} onClick={onSave}>{t("settings.subSaveAppVisibility")}</Button>
      </CardContent>
    </Card>
  );
}
