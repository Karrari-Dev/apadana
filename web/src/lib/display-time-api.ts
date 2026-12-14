import { settingsApi } from "@/lib/api/endpoints";
import { isCustomerSubscriptionPath } from "@/lib/subscription-path";
import { isSubscriptionUiMode } from "@/lib/ui-mode";

export function shouldFetchSubscriptionDisplayTime(
  pathname: string | null | undefined,
  subscriptionUi: boolean,
): boolean {
  return subscriptionUi || isCustomerSubscriptionPath(pathname);
}

export function fetchDisplayTimePublic() {
  const pathname = typeof window !== "undefined" ? window.location.pathname : "";
  return shouldFetchSubscriptionDisplayTime(pathname, isSubscriptionUiMode())
    ? settingsApi.subscriptionSettingsPublic()
    : settingsApi.panelPublic();
}
