import { Suspense } from "react";
import { ApiDocsRouteLoading } from "@/components/navigation/route-loading";
import { ApiDocsPageContent } from "./api-docs-page-content";

export default function ApiDocsPage() {
  return (
    <Suspense fallback={<ApiDocsRouteLoading />}>
      <ApiDocsPageContent />
    </Suspense>
  );
}
