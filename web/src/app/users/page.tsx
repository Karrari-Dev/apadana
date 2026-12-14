import { Suspense } from "react";
import { UsersRouteLoading } from "@/components/navigation/route-loading";
import UsersPageContent from "./users-page-content";
import { GoUsersPage } from "@/components/users/go-users-page";
import { GO_BACKEND } from "@/lib/go-capabilities";

export default function UsersPage() {
  return (
    <Suspense fallback={<UsersRouteLoading />}>
      {GO_BACKEND ? <GoUsersPage /> : <UsersPageContent />}
    </Suspense>
  );
}
