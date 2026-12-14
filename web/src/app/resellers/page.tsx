import { Suspense } from "react";
import { ResellersRouteLoading } from "@/components/navigation/route-loading";
import ResellersPageClient from "./resellers-page-client";

export default function ResellersPage() {
  return (
    <Suspense fallback={<ResellersRouteLoading />}>
      <ResellersPageClient />
    </Suspense>
  );
}
