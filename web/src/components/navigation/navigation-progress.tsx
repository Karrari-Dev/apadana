"use client";

import { createContext, useContext, useTransition } from "react";
import { cn } from "@/lib/utils";

type NavigationProgressContextValue = {
  startNavigation: (action: () => void) => void;
  isNavigating: boolean;
};

const NavigationProgressContext = createContext<NavigationProgressContextValue | null>(null);

export function NavigationProgressProvider({ children }: { children: React.ReactNode }) {
  const [isPending, startTransition] = useTransition();

  const value: NavigationProgressContextValue = {
    isNavigating: isPending,
    startNavigation: (action) => {
      startTransition(action);
    },
  };

  return (
    <NavigationProgressContext.Provider value={value}>
      <div
        aria-hidden
        className={cn(
          "pointer-events-none fixed inset-x-0 top-0 z-[60] h-0.5 origin-left bg-accent transition-transform duration-300",
          isPending ? "scale-x-100 opacity-100" : "scale-x-0 opacity-0",
        )}
      />
      {children}
    </NavigationProgressContext.Provider>
  );
}

export function useNavigationProgress() {
  return useContext(NavigationProgressContext);
}
