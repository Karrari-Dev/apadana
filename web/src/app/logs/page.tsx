import { Suspense } from "react";
import { LogsRouteLoading } from "@/components/navigation/route-loading";
import LogsPageContent from "./logs-page-content";

export default function LogsPage() {
  return (
    <Suspense fallback={<LogsRouteLoading />}>
      <LogsPageContent />
    </Suspense>
  );
}
