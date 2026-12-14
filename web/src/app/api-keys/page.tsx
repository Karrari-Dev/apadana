import { Suspense } from "react";
import { ApiKeysRouteLoading } from "@/components/navigation/route-loading";
import { ApiKeysPageContent } from "./api-keys-page-content";

export default function ApiKeysPage() {
  return (
    <Suspense fallback={<ApiKeysRouteLoading />}>
      <ApiKeysPageContent />
    </Suspense>
  );
}
