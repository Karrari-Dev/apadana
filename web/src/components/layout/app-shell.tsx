"use client";

import { Suspense } from "react";
import { ErrorBoundary } from "@/components/error-boundary";
import { AuthGuard } from "@/components/layout/auth-guard";
import { Sidebar } from "@/components/layout/sidebar";
import { ShellScrollReset } from "@/components/layout/shell-scroll-reset";
import { Topbar } from "@/components/layout/topbar";
import { NavigationWarmup } from "@/components/providers/navigation-warmup";
import { RouteChunkPrefetch } from "@/components/providers/route-chunk-prefetch";
import { NavigationProgressProvider } from "@/components/navigation/navigation-progress";
import { NodeJobsChrome, NodeJobsProvider } from "@/components/nodes/node-job-provider";
import { resetDocumentScroll } from "@/lib/shell-scroll";
import { Skeleton } from "@/components/ui/skeleton";
import { panelLatinFont } from "@/lib/panel-typography";
import styles from "./panel-shell.module.css";

function TopbarFallback() {
  return (
    <header className="app-header-glass sticky top-0 z-40 flex h-16 w-full shrink-0 items-center border-b border-border px-4 md:px-6">
      <Skeleton className="h-8 w-32" />
    </header>
  );
}

export function AppShell({ children, navigationPath }: { children: React.ReactNode; navigationPath?: string }) {
  return (
    <div className={`apd-neo-tokens ${styles.root} ${panelLatinFont.variable}`} data-panel-redesign-shell>
    <AuthGuard>
        <NavigationProgressProvider>
          <NodeJobsProvider>
            <NavigationWarmup />
            <RouteChunkPrefetch />
            <ShellScrollReset />
            <a
              href="#main-content"
              className="sr-only focus:not-sr-only focus:absolute focus:start-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-card focus:px-4 focus:py-2 focus:shadow-elevated"
              onClick={(event) => {
                event.preventDefault();
                document.getElementById("main-content")?.focus({ preventScroll: true });
              }}
            >
              Skip to main content
            </a>
            <div data-app-shell className={`app-shell-glass ${styles.shell}`}>
              <Sidebar internalPathOverride={navigationPath} />
              <div data-app-columns className={styles.column}>
              <Suspense fallback={<TopbarFallback />}>
                <Topbar navigationPath={navigationPath} />
              </Suspense>
              <NodeJobsChrome />
                <main
                  id="main-content"
                  data-app-main
                  className={`min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden overscroll-y-contain ${styles.main}`}
                  tabIndex={-1}
                  onFocus={(event) => {
                    if (event.target === event.currentTarget) resetDocumentScroll();
                  }}
                >
                  <div className="page-stack">
                    <ErrorBoundary>{children}</ErrorBoundary>
                  </div>
                </main>
              </div>
            </div>
          </NodeJobsProvider>
        </NavigationProgressProvider>
    </AuthGuard>
    </div>
  );
}
