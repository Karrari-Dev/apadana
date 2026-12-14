"use client";

import { useEffect } from "react";
import { usePanelRouter } from "@/components/providers/panel-prefix-provider";

export default function HomePage() {
  const router = usePanelRouter();

  useEffect(() => {
    router.replace("/users");
  }, [router]);

  return (
    <div data-apadana-boot-loading="1" className="flex app-fill-h items-center justify-center text-sm text-muted-foreground">
      Loading…
    </div>
  );
}
