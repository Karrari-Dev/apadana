"use client";

import { AdminSessionProvider, useAdminSession } from "@/components/providers/admin-session-provider";
import { ResellerLocaleProvider } from "@/components/providers/i18n-provider";

function AccountLocale({ children }: { children: React.ReactNode }) {
  const account = useAdminSession();
  return account?.role === "reseller"
    ? <ResellerLocaleProvider key={account.id} id={account.id}>{children}</ResellerLocaleProvider>
    : children;
}

export function AuthGuard({ children }: { children: React.ReactNode }) {
  return <AdminSessionProvider><AccountLocale>{children}</AccountLocale></AdminSessionProvider>;
}
