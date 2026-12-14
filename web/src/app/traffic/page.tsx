import { Suspense } from "react";
import { TrafficRouteLoading } from "@/components/navigation/route-loading";
import TrafficPageContent from "./traffic-page-content";

export default function TrafficPage() {
  return (
    <Suspense fallback={<TrafficRouteLoading />}>
      <TrafficPageContent />
    </Suspense>
  );
}
