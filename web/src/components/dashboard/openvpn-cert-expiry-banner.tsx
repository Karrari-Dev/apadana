"use client";

import { useQuery } from "@tanstack/react-query";
import { useI18n } from "@/components/providers/i18n-provider";
import { usersApi } from "@/lib/api/endpoints";

export function OpenVpnCertExpiryBanner() {
  const { t } = useI18n();
  const query = useQuery({
    queryKey: ["openvpn", "certificates", "expiring"],
    queryFn: () => usersApi.openvpnExpiringCertificates(),
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    enabled: true,
  });

  const rows = query.data?.expiring ?? [];
  if (!rows.length) {
    return null;
  }

  const sample = rows
    .slice(0, 5)
    .map((row) => `${row.username} (${row.days_remaining}d)`)
    .join(", ");
  const more =
    rows.length > 5 ? t("dashboard.openVpnCert.more", { count: rows.length - 5 }) : "";

  return (
    <div
      role="status"
      className="rounded-md banner-warning px-4 py-3 text-sm"
    >
      <p className="font-medium">{t("dashboard.openVpnCert.title")}</p>
      <p className="mt-1 opacity-90">
        {t("dashboard.openVpnCert.summary", {
          count: rows.length,
          days: query.data?.renew_within_days ?? 90,
          sample,
          more,
        })}
      </p>
    </div>
  );
}
