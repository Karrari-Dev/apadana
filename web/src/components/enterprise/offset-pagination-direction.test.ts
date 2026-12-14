import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

const actor = vi.hoisted(() => ({ locale: "en" as "en" | "fa" }));
vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  return { useI18n: () => ({ t: (key: string, vars?: Record<string, string | number>) => t(actor.locale, key, vars) }) };
});
import { OffsetPagination } from "./offset-pagination";
import { t } from "@/lib/i18n";

describe("optional pagination range directional presentation", () => {
  it.each(["en", "fa"] as const)("keeps default %s callers' existing exact labels", locale => {
    actor.locale = locale;
    const html = renderToStaticMarkup(createElement(OffsetPagination, { page: 1, pageSize: 50, totalCount: 115, onPageChange: () => undefined }));
    expect(html).toContain(t(locale, "common.paginationRange", { from: 1, to: 50, total: 115 }));
    expect(html).not.toContain("\u2066");
    expect(html).not.toContain("\u2069");
  });
  it("isolates the whole from–to pair and total on the opted-in last page", () => {
    actor.locale = "fa";
    const html = renderToStaticMarkup(createElement(OffsetPagination, { page: 3, pageSize: 50, totalCount: 115, isolateRange: true, onPageChange: () => undefined }));
    expect(html).toContain("\u2066101–115\u2069 از \u2066115\u2069");
    expect(html).toContain('aria-label="قبلی"');
    expect(html).toContain('aria-label="بعدی"');
  });
});
