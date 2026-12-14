import { Skeleton } from "@/components/ui/skeleton";

export function ShellBootstrapSkeleton() {
  return (
    <div data-app-shell className="app-shell-glass flex-col" aria-label="Loading panel">
      <header className="app-header-glass sticky top-0 z-40 flex h-16 w-full shrink-0 items-center border-b border-border px-4 md:px-6">
        <Skeleton className="h-8 w-32" />
      </header>
      <div data-app-columns className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
        <aside className="app-sidebar hidden h-full w-64 shrink-0 flex-col border-e border-sidebar-border md:flex">
          <div className="border-b border-sidebar-border px-4 py-4">
            <Skeleton className="h-10 w-36" />
          </div>
          <div className="space-y-2 p-3">
            {Array.from({ length: 8 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full rounded-md" />
            ))}
          </div>
        </aside>
        <main
          data-app-main
          className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-3 pb-[max(2rem,calc(var(--shell-r)+1rem))] sm:p-4 sm:pb-8 md:p-6 md:pb-10"
        >
          <div className="page-stack space-y-6">
            <Skeleton className="h-8 w-48" />
            <Skeleton className="h-64 w-full rounded-lg" />
          </div>
        </main>
      </div>
    </div>
  );
}
