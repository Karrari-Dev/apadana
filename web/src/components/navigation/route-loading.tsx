import { CardGridSkeleton, TableSkeleton } from "@/components/enterprise/table-skeleton";
import { Skeleton } from "@/components/ui/skeleton";

function PageHeaderSkeleton() {
  return (
    <div className="space-y-2">
      <Skeleton className="h-8 w-44" />
      <Skeleton className="h-4 w-80 max-w-full" />
    </div>
  );
}

export function DashboardRouteLoading() {
  return (
    <div className="page-stack space-y-6 sm:space-y-8" aria-label="Loading overview">
      <PageHeaderSkeleton />
      <Skeleton className="h-40 w-full rounded-xl" />
      <div className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
        {Array.from({ length: 6 }, (_, i) => (
          <Skeleton key={i} className="h-28 rounded-lg" />
        ))}
      </div>
      <Skeleton className="h-72 rounded-lg" />
    </div>
  );
}

export function UsersRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading users">
      <PageHeaderSkeleton />
      <Skeleton className="h-10 w-full max-w-xl" />
      <TableSkeleton rows={8} cols={7} />
    </div>
  );
}

export function SessionsRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading sessions">
      <PageHeaderSkeleton />
      <Skeleton className="h-9 w-full max-w-xl" />
      <TableSkeleton rows={10} cols={6} />
    </div>
  );
}

export function NodesRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading nodes">
      <PageHeaderSkeleton />
      <CardGridSkeleton count={3} />
    </div>
  );
}

export function TrafficRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading traffic">
      <PageHeaderSkeleton />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }, (_, i) => (
          <Skeleton key={i} className="h-28 rounded-lg" />
        ))}
      </div>
      <Skeleton className="h-64 w-full rounded-xl" />
    </div>
  );
}

export function SettingsRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading settings">
      <PageHeaderSkeleton />
      <Skeleton className="h-10 w-full max-w-lg" />
      <Skeleton className="h-80 w-full rounded-lg" />
    </div>
  );
}

export function LogsRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading logs">
      <PageHeaderSkeleton />
      <Skeleton className="h-10 w-48" />
      <TableSkeleton rows={6} cols={4} />
    </div>
  );
}

export function ResellersRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading resellers">
      <PageHeaderSkeleton />
      <TableSkeleton rows={6} cols={5} />
    </div>
  );
}

export function ApiDocsRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading API docs">
      <PageHeaderSkeleton />
      <Skeleton className="h-40 w-full rounded-lg" />
      <Skeleton className="h-64 w-full rounded-lg" />
    </div>
  );
}

export function ApiKeysRouteLoading() {
  return (
    <div className="space-y-6" aria-label="Loading API keys">
      <PageHeaderSkeleton />
      <TableSkeleton rows={5} cols={4} />
    </div>
  );
}
