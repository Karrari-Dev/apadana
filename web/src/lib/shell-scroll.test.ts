import { afterEach, describe, expect, it, vi } from "vitest";

import { resetDocumentScroll, resetMainScroll, resetShellScroll } from "@/lib/shell-scroll";

describe("resetShellScroll", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("zeros the document and the main scroller", () => {
    const main = { scrollTop: 420 };
    const html = { scrollTop: 80 };
    const body = { scrollTop: 40 };
    const scrollTo = vi.fn();
    vi.stubGlobal("window", { scrollTo });
    vi.stubGlobal("document", {
      documentElement: html,
      body,
      getElementById: (id: string) => (id === "main-content" ? main : null),
    });

    resetShellScroll();

    expect(html.scrollTop).toBe(0);
    expect(body.scrollTop).toBe(0);
    expect(main.scrollTop).toBe(0);
    expect(scrollTo).toHaveBeenCalledWith(0, 0);
  });

  it("resetMainScroll is a no-op without #main-content", () => {
    vi.stubGlobal("document", { getElementById: () => null });
    expect(() => resetMainScroll()).not.toThrow();
  });

  it("resetDocumentScroll calls window.scrollTo", () => {
    const scrollTo = vi.fn();
    vi.stubGlobal("window", { scrollTo });
    vi.stubGlobal("document", {
      documentElement: { scrollTop: 12 },
      body: { scrollTop: 8 },
    });
    resetDocumentScroll();
    expect(scrollTo).toHaveBeenCalledWith(0, 0);
  });
});
