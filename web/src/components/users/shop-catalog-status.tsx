"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";

type ShopCatalogStatusProps = {
  pending: boolean;
  failed: boolean;
  loadingText: string;
  errorText: string;
  onRetry?: () => void;
  retrying?: boolean;
};

export function ShopCatalogStatus({
  pending,
  failed,
  loadingText,
  errorText,
  onRetry,
  retrying = false,
}: ShopCatalogStatusProps) {
  const { t } = useI18n();
  if (pending) {
    return <p className="text-sm text-muted-foreground">{loadingText}</p>;
  }
  if (!failed) return null;
  return (
    <div className="space-y-2">
      <p className="text-sm text-destructive">{errorText}</p>
      {onRetry ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={retrying}
          onClick={() => onRetry()}
        >
          {retrying ? t("common.loading") : t("common.retry")}
        </Button>
      ) : null}
    </div>
  );
}
