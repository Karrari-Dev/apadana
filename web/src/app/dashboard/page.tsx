import { Suspense } from "react";
import { DashboardRouteLoading } from "@/components/navigation/route-loading";
import DashboardPageContent from "./dashboard-page-content";

export default function DashboardPage() {
  return (
    <Suspense fallback={<DashboardRouteLoading />}>
      <DashboardPageContent />
    </Suspense>
  );
}
