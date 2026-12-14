"use client";

import { useMemo, useState } from "react";
import { ChevronDown, Download } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import {
  detectClientPlatform,
  displayAppHref,
  PLATFORM_ORDER,
  primaryAppPlatform,
} from "@/lib/subscription-apps";
import { cn } from "@/lib/utils";
import type { SubscriptionAppLinks, SubscriptionPortalProtocol } from "@/types/api";
import styles from "./subscription-portal.module.css";

type ProtocolKey = SubscriptionPortalProtocol["protocol"];

export function ProtocolAppDownload({
  protocol,
  apps,
}: {
  protocol: ProtocolKey;
  apps: SubscriptionAppLinks | undefined;
}) {
  const { t } = useI18n();
  const detected = useMemo(
    () => detectClientPlatform(typeof navigator === "undefined" ? "" : navigator.userAgent),
    [],
  );
  const [othersOpen, setOthersOpen] = useState(false);

  const stored = apps?.[protocol];
  const hrefs = Object.fromEntries(
    PLATFORM_ORDER.map((platform) => [platform, displayAppHref(stored?.[platform], protocol, platform, stored?.hidden?.[platform]) ?? ""]),
  );
  const primaryPlatform = detected !== "unknown" && stored?.hidden?.[detected] ? null : primaryAppPlatform(hrefs, detected);
  const primaryUrl = primaryPlatform ? hrefs[primaryPlatform] || null : null;
  const others = PLATFORM_ORDER.filter((platform) => platform !== primaryPlatform && hrefs[platform]);
  const label = (platform: string) => {
    const setup = protocol === "l2tp";
    return t(setup ? "subscription.appsSetup" : "subscription.appsDownload", { platform: t(`subscription.platform.${platform}`) });
  };

  return (
    <div className="min-w-0 space-y-2" data-subscription-app={protocol}>
      {primaryUrl && primaryPlatform ? (
        <Button asChild variant="outline" className="w-full min-w-0">
          <a href={primaryUrl} target="_blank" rel="noopener noreferrer" data-subscription-app-primary={primaryPlatform}>
            <Download className={cn(styles.mark, "h-4 w-4 shrink-0")} />
            <span className="min-w-0 truncate">{label(primaryPlatform)}</span>
          </a>
        </Button>
      ) : (
        <div className="grid gap-2">
          {PLATFORM_ORDER.filter((platform) => hrefs[platform]).map((platform) => (
            <Button key={platform} asChild variant="outline" className="w-full">
              <a href={hrefs[platform]} target="_blank" rel="noopener noreferrer">
                <Download className={cn(styles.mark, "h-4 w-4 shrink-0")} />
                {label(platform)}
              </a>
            </Button>
          ))}
        </div>
      )}
      {others.length > 0 && primaryPlatform ? (
        <div>
          <button
            type="button"
            className={styles.otherPlatforms}
            data-subscription-apps-other={protocol}
            aria-expanded={othersOpen}
            onClick={() => setOthersOpen((open) => !open)}
          >
            <ChevronDown className={cn(styles.mark, "h-4 w-4 shrink-0 transition-transform", othersOpen && "rotate-180")} />
            <span>{t("subscription.appsOther")}</span>
          </button>
          {othersOpen ? (
            <div className="mt-2 grid gap-2">
              {others.map((platform) => (
                <Button key={platform} asChild variant="outline" size="sm" className="w-full">
                  <a href={hrefs[platform]} target="_blank" rel="noopener noreferrer">
                    {label(platform)}
                  </a>
                </Button>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
      <p className="text-sm text-muted-foreground">{t(`subscription.guide.${protocol}`)}</p>
    </div>
  );
}
