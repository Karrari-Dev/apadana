import { Suspense } from "react";
import { SettingsRouteLoading } from "@/components/navigation/route-loading";
import SettingsPageContent from "./settings-page-content";

export default function SettingsPage() {
  return (
    <Suspense fallback={<SettingsRouteLoading />}>
      <SettingsPageContent />
    </Suspense>
  );
}
