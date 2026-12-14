"use client";

import {
  applyAccent2Color,
  applyAccentColor,
  applyMutedTextColor,
  applyPrimaryTextColor,
  currentThemeMode,
  isHexColor,
  type ThemeColorPack,
  type ThemeMode,
} from "@/components/providers/theme-fx";
import type { AdminThemePublic } from "@/types/api";

export function subLogoUrl(token: string, rev = "1"): string {
  const safeRev = /^[a-f0-9]+$/i.test(rev) ? rev : "1";
  return `/api/v1/sub/${encodeURIComponent(token)}/brand/logo?v=${safeRev}`;
}

const GENERIC_FAVICON =
  "data:image/svg+xml," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#64748b"/></svg>',
  );

function faviconHref(href: string | null): string {
  if (href && href.startsWith("/api/v1/") && !/["'\\]/.test(href)) return href;
  return GENERIC_FAVICON;
}

export function captureFavicons(): () => void {
  if (typeof document === "undefined") return () => undefined;
  const nodes = Array.from(
    document.querySelectorAll<HTMLLinkElement>('link[rel="icon"], link[rel="apple-touch-icon"]'),
  );
  const previous = nodes.map((node) => ({ node, href: node.getAttribute("href") }));
  return () => {
    for (const { node, href: prev } of previous) {
      if (prev) node.setAttribute("href", prev);
    }
    document.querySelectorAll("link[data-sub-favicon]").forEach((node) => node.remove());
  };
}

export function applyBrandFavicon(href: string | null): void {
  if (typeof document === "undefined") return;
  const next = faviconHref(href);
  if (!document.querySelector('link[rel="icon"]')) {
    const link = document.createElement("link");
    link.rel = "icon";
    link.dataset.subFavicon = "1";
    document.head.appendChild(link);
  }
  const nodes = document.querySelectorAll<HTMLLinkElement>(
    'link[rel="icon"], link[rel="apple-touch-icon"]',
  );
  for (const node of nodes) node.setAttribute("href", next);
}

function applyThemeColorMeta(accent: string | null, mode: ThemeMode) {
  let meta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"][data-sub-theme="1"]');
  if (!meta) {
    meta = document.createElement("meta");
    meta.name = "theme-color";
    meta.dataset.subTheme = "1";
    document.head.appendChild(meta);
  }
  if (accent && isHexColor(accent)) {
    meta.setAttribute("content", accent);
    return;
  }
  meta.setAttribute("content", mode === "dark" ? "#0f172a" : "#f8fafc");
}

export function syncSubscriptionThemeClass(mode: ThemeMode) {
  const root = document.documentElement;
  root.classList.remove("light", "dark");
  root.classList.add(mode);
  root.style.colorScheme = mode;
}

export function clearSubscriptionTheme() {
  if (typeof document === "undefined") return;
  applyPrimaryTextColor(null);
  applyMutedTextColor(null);
  applyAccentColor(null);
  document.querySelectorAll('meta[name="theme-color"][data-sub-theme="1"]').forEach((node) => node.remove());
}

export function paintSubscriptionTheme(theme: AdminThemePublic | undefined, mode: ThemeMode = currentThemeMode()) {
  if (typeof document === "undefined") return;
  syncSubscriptionThemeClass(mode);
  const pack: ThemeColorPack = mode === "dark" ? (theme?.dark ?? {}) : (theme?.light ?? {});
  applyPrimaryTextColor(pack.textPrimary ?? null);
  applyMutedTextColor(pack.textMuted ?? null);
  applyAccentColor(pack.accent ?? null);
  applyAccent2Color(pack.accentGradient ?? null);
  applyThemeColorMeta(pack.accent ?? null, mode);
}
