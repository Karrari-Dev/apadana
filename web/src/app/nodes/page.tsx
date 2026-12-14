import { Suspense } from "react";
import { NodesRouteLoading } from "@/components/navigation/route-loading";
import NodesPageContent from "./nodes-page-content";

export default function NodesPage() {
  return (
    <Suspense fallback={<NodesRouteLoading />}>
      <NodesPageContent />
    </Suspense>
  );
}
