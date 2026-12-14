"use client";

import { useEffect } from "react";


const RELOAD_GUARD_KEY = "apadana:chunk-reload-at";
const RELOAD_COOLDOWN_MS = 20_000;

function isChunkLoadError(message: string): boolean {
  const m = message.toLowerCase();
  return (
    m.includes("loading chunk") ||
    m.includes("loading css chunk") ||
    m.includes("dynamically imported module") ||
    m.includes("failed to fetch dynamically imported module") ||
    m.includes("importing a module script failed")
  );
}

function reloadOnce(): void {
  try {
    const last = Number(sessionStorage.getItem(RELOAD_GUARD_KEY) ?? "0");
    if (Date.now() - last < RELOAD_COOLDOWN_MS) return; 
    sessionStorage.setItem(RELOAD_GUARD_KEY, String(Date.now()));
  } catch {
  }
  window.location.reload();
}

export function ChunkReloadGuard() {
  useEffect(() => {
    const onError = (event: ErrorEvent) => {
      if (event?.message && isChunkLoadError(event.message)) {
        reloadOnce();
      }
    };
    const onRejection = (event: PromiseRejectionEvent) => {
      const reason = event?.reason;
      const message = typeof reason === "string" ? reason : (reason?.message ?? "");
      if (message && isChunkLoadError(message)) {
        reloadOnce();
      }
    };
    window.addEventListener("error", onError);
    window.addEventListener("unhandledrejection", onRejection);
    return () => {
      window.removeEventListener("error", onError);
      window.removeEventListener("unhandledrejection", onRejection);
    };
  }, []);

  return null;
}
