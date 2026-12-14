"use client";

import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { qrDataUrl } from "@/lib/qr";
import { cn } from "@/lib/utils";

type QrCodeImageProps = {
  payload: string;
  size?: number;
  className?: string;
  alt?: string;
};

export function QrCodeImage({ payload, size = 220, className, alt }: QrCodeImageProps) {
  const { t } = useI18n();
  const [src, setSrc] = useState<string | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setSrc(null);
    setError(false);
    void qrDataUrl(payload, { size })
      .then((url) => {
        if (!cancelled) setSrc(url);
      })
      .catch(() => {
        if (!cancelled) setError(true);
      });
    return () => {
      cancelled = true;
    };
  }, [payload, size]);

  if (error) {
    return (
      <p className="py-6 text-center text-xs text-destructive">{t("common.qrRenderError")}</p>
    );
  }

  if (!src) {
    return (
      <div
        className={cn("flex items-center justify-center", className)}
        style={{ width: size, height: size, maxWidth: "100%" }}
      >
        <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  return (
    // eslint-disable-next-line @next/next/no-img-element -- data URL from local QR encoder
    <img src={src} alt={alt ?? t("common.qrAlt")} width={size} height={size} className={cn("h-auto max-w-full rounded-md", className)} />
  );
}

export function WireGuardQr(props: QrCodeImageProps) {
  const { t } = useI18n();
  return <QrCodeImage {...props} alt={props.alt ?? t("subscription.qrAltWireGuard")} />;
}
