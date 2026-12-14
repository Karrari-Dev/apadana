"use client";

import { useLayoutEffect, useState } from "react";
import { useParams, usePathname } from "next/navigation";
import { ErrorBoundary } from "@/components/error-boundary";
import { useI18n } from "@/components/providers/i18n-provider";
import { SubscriptionPortalView } from "@/components/subscription/subscription-portal-view";
import { resolveSubscriptionToken } from "@/lib/subscription-token";

export default function SubscriptionPortalPage() {
  const { t } = useI18n();
  return (
    <ErrorBoundary
      fallbackTitle={t("subscription.unavailableTitle")}
      retryLabel={t("common.retry")}
      publicSafe
    >
      <SubscriptionPortalInner />
    </ErrorBoundary>
  );
}

function SubscriptionPortalInner() {
  const { t } = useI18n();
  const params = useParams<{ token?: string }>();
  const pathname = usePathname();
  const [token, setToken] = useState("");

  useLayoutEffect(() => {
    setToken(resolveSubscriptionToken(params?.token, pathname));
  }, [params?.token, pathname]);

  if (!token) {
    return <div className="p-6 text-sm text-muted-foreground">{t("subscription.loadingPortal")}</div>;
  }
  return <SubscriptionPortalView token={token} />;
}
