import fs from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it } from "vitest";

import {
  APP_COMPACT_ATTR,
  APP_LAYOUT_ATTR,
  applyAppViewportBox,
  BROWSER_ZOOM_ATTR,
  DESKTOP_SITE_ATTR,
  DESKTOP_SITE_LAYOUT_MIN_PX,
  DESKTOP_SITE_PINCH_DOWN,
  DESKTOP_SITE_PINCH_UP,
  DESKTOP_SITE_RELOCK_DOWN,
  DESKTOP_SITE_RELOCK_UP,
  desktopSiteChromeHeight,
  isBrowserPageZoom,
  isMobileDesktopSite,
  isNativeCameraZoom,
  isViewportZoomed,
  isViewportZoomedOut,
  LAYOUT_COMPACT_MAX_PX,
  LAYOUT_WIDE_MIN_PX,
  layoutModeForWidth,
  PAGE_ZOOM_ATTR,
  PHONE_SCREEN_SHORT_MAX_PX,
  readAppViewportBox,
  rectRelativeToBox,
  resetDesktopBaselineScale,
  shouldUnfixShell,
  syncAppViewport,
  VIEWPORT_ZOOM_IN_SCALE,
  VIEWPORT_ZOOM_IN_WIDTH_RATIO,
  viewportLockBootstrapScript,
} from "@/lib/app-viewport";

beforeEach(() => {
  resetDesktopBaselineScale();
});

describe("isViewportZoomed", () => {
  it("treats pinch / zoom-in scale as zoom", () => {
    expect(
      isViewportZoomed(
        { height: 400, width: 200, offsetTop: 0, offsetLeft: 0, scale: 2 },
        { innerHeight: 800, innerWidth: 390 },
      ),
    ).toBe(true);
  });

  it("does not treat zoom-out / desktop-site scale as pinch-in", () => {
    expect(
      isViewportZoomed(
        { height: 1600, width: 1920, offsetTop: 0, offsetLeft: 0, scale: 0.67 },
        { innerHeight: 1600, innerWidth: 1920 },
      ),
    ).toBe(false);
  });

  it("does not treat zoom-out as pinch-in even if visual width is smaller", () => {
    expect(
      isViewportZoomed(
        { height: 900, width: 1600, offsetTop: 0, offsetLeft: 0, scale: 0.5 },
        { innerHeight: 1600, innerWidth: 2400 },
      ),
    ).toBe(false);
  });

  it("treats a narrower visual slice as zoom-in even if scale is missing", () => {
    expect(
      isViewportZoomed(
        { height: 400, width: 200, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 800, innerWidth: 390 },
      ),
    ).toBe(true);
  });

  it("does not treat a classic scrollbar gap as zoom-in", () => {
    expect(
      isViewportZoomed(
        { height: 640, width: 345, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 640, innerWidth: 360 },
      ),
    ).toBe(false);
  });

  it("does not treat the mobile URL bar as zoom", () => {
    expect(
      isViewportZoomed(
        { height: 640, width: 390, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 800, innerWidth: 390 },
      ),
    ).toBe(false);
  });
});

describe("isViewportZoomedOut", () => {
  it("detects Android Desktop site / pinch-out scale", () => {
    expect(
      isViewportZoomedOut({ height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.4 }),
    ).toBe(true);
  });

  it("is false at 100%", () => {
    expect(
      isViewportZoomedOut({ height: 800, width: 390, offsetTop: 0, offsetLeft: 0, scale: 1 }),
    ).toBe(false);
  });
});

describe("isNativeCameraZoom", () => {
  it("is true for Android Desktop site", () => {
    expect(
      isNativeCameraZoom(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.4 },
        { innerHeight: 1700, innerWidth: 980 },
      ),
    ).toBe(true);
  });

  it("is true for pinch-in", () => {
    expect(
      isNativeCameraZoom(
        { height: 400, width: 195, offsetTop: 0, offsetLeft: 0, scale: 2 },
        { innerHeight: 800, innerWidth: 390 },
      ),
    ).toBe(true);
  });

  it("is false for Ctrl+/- (scale 1, innerWidth already zoomed)", () => {
    expect(
      isNativeCameraZoom(
        { height: 650, width: 1280, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 650, innerWidth: 1280, outerWidth: 1920, outerHeight: 1080 },
      ),
    ).toBe(false);
  });
});

describe("isMobileDesktopSite", () => {
  const phoneScreen = { width: 390, height: 844 };

  it("is true when Chrome fits a 980 layout onto a phone (scale < 1)", () => {
    expect(
      isMobileDesktopSite(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.4 },
        { innerHeight: 1700, innerWidth: 980 },
        phoneScreen,
      ),
    ).toBe(true);
  });

  it("is true when Desktop site keeps scale 1 but innerWidth is 980 on a phone screen", () => {
    expect(
      isMobileDesktopSite(
        { height: 1688, width: 980, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 1688, innerWidth: 980 },
        phoneScreen,
      ),
    ).toBe(true);
  });

  it("is false on a real PC window", () => {
    expect(
      isMobileDesktopSite(
        { height: 900, width: 1280, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 900, innerWidth: 1280 },
        { width: 1920, height: 1080 },
      ),
    ).toBe(false);
  });

  it("is false on a 768-tall laptop (short side is not a phone)", () => {
    expect(
      isMobileDesktopSite(
        { height: 768, width: 1366, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 768, innerWidth: 1366 },
        { width: 1366, height: 768 },
      ),
    ).toBe(false);
  });

  it("is false on a phone at 100% (mobile layout)", () => {
    expect(
      isMobileDesktopSite(
        { height: 640, width: 390, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 800, innerWidth: 390 },
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("is false in landscape phone mobile (innerWidth under 980)", () => {
    expect(
      isMobileDesktopSite(
        { height: 390, width: 844, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 390, innerWidth: 844 },
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("is false for pinch-out on a narrow phone layout", () => {
    expect(
      isMobileDesktopSite(
        { height: 800, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.8 },
        { innerHeight: 800, innerWidth: 390 },
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("is false for pinch-out on a real PC (wide visual, wide screen)", () => {
    expect(
      isMobileDesktopSite(
        { height: 1600, width: 2400, offsetTop: 0, offsetLeft: 0, scale: 0.5 },
        { innerHeight: 1600, innerWidth: 2400 },
        { width: 1920, height: 1080 },
      ),
    ).toBe(false);
  });
});

describe("shouldUnfixShell", () => {
  const phoneScreen = { width: 390, height: 844 };

  it("does not unfix Desktop site at auto-fit", () => {
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.4 },
        { innerHeight: 1700, innerWidth: 980 },
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("does not unfix Desktop site when scale stays 1", () => {
    expect(
      shouldUnfixShell(
        { height: 1688, width: 980, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 1688, innerWidth: 980 },
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("locks Desktop site at the auto-fit baseline, then unfixes a real pinch", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.42 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.6 },
        win,
        phoneScreen,
      ),
    ).toBe(true);
  });

  it("ignores tiny Desktop site scale noise around the baseline", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.42 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.44 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("takes a fresh Desktop site baseline after leaving and re-entering", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.42 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
    expect(
      shouldUnfixShell(
        { height: 640, width: 390, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 800, innerWidth: 390 },
        phoneScreen,
      ),
    ).toBe(false);
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.5 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.54 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("unfixes pinch-in on a phone", () => {
    expect(
      shouldUnfixShell(
        { height: 320, width: 195, offsetTop: 40, offsetLeft: 80, scale: 2 },
        { innerHeight: 800, innerWidth: 390 },
        phoneScreen,
      ),
    ).toBe(true);
  });

  it("unfixes pinch-out on a phone that is not Desktop site", () => {
    expect(
      shouldUnfixShell(
        { height: 800, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.8 },
        { innerHeight: 800, innerWidth: 390 },
        phoneScreen,
      ),
    ).toBe(true);
  });

  it("re-locks Desktop site when pinch returns to the auto-fit baseline", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    const visual = { height: 844, width: 390, offsetTop: 0, offsetLeft: 0 };
    expect(shouldUnfixShell({ ...visual, scale: 0.42 }, win, phoneScreen)).toBe(false);
    expect(shouldUnfixShell({ ...visual, scale: 0.6 }, win, phoneScreen)).toBe(true);
    expect(shouldUnfixShell({ ...visual, scale: 0.42 }, win, phoneScreen)).toBe(false);
  });

  it("re-locks when Chrome snaps back to a full-layout camera", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.4 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 1 },
        win,
        phoneScreen,
      ),
    ).toBe(true);
    expect(
      shouldUnfixShell(
        { height: 1688, width: 980, offsetTop: 0, offsetLeft: 0, scale: 1 },
        win,
        phoneScreen,
      ),
    ).toBe(false);
  });

  it("keeps a mid pinch unfixed until the scale is close to baseline", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    const visual = { height: 844, width: 390, offsetTop: 0, offsetLeft: 0 };
    expect(shouldUnfixShell({ ...visual, scale: 0.5 }, win, phoneScreen)).toBe(false);
    expect(shouldUnfixShell({ ...visual, scale: 0.5 * 1.12 }, win, phoneScreen)).toBe(true);
    expect(shouldUnfixShell({ ...visual, scale: 0.5 * 1.08 }, win, phoneScreen)).toBe(true);
    expect(shouldUnfixShell({ ...visual, scale: 0.5 * 1.04 }, win, phoneScreen)).toBe(false);
  });
});

describe("isBrowserPageZoom", () => {
  it("is false at 100% with only browser chrome", () => {
    expect(
      isBrowserPageZoom({
        innerWidth: 1904,
        innerHeight: 970,
        outerWidth: 1920,
        outerHeight: 1080,
      }),
    ).toBe(false);
  });

  it("detects Ctrl+/- zoom-in on both axes", () => {
    expect(
      isBrowserPageZoom({
        innerWidth: 1280,
        innerHeight: 650,
        outerWidth: 1920,
        outerHeight: 1080,
      }),
    ).toBe(true);
  });

  it("ignores a docked side DevTools pane (width-only shrink)", () => {
    expect(
      isBrowserPageZoom({
        innerWidth: 900,
        innerHeight: 1000,
        outerWidth: 1920,
        outerHeight: 1080,
      }),
    ).toBe(false);
  });

  it("ignores missing outer size (mobile / some WebViews)", () => {
    expect(isBrowserPageZoom({ innerWidth: 390, innerHeight: 800 })).toBe(false);
  });
});

describe("desktopSiteChromeHeight", () => {
  it("uses visual height when the visual width is the desktop layout", () => {
    expect(
      desktopSiteChromeHeight(
        { height: 1688, width: 980, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 1688, innerWidth: 980 },
      ),
    ).toBe(1688);
  });

  it("converts a phone visual slice through scale so the glass fills the screen", () => {
    expect(
      desktopSiteChromeHeight(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.4 },
        { innerHeight: 1700, innerWidth: 980 },
      ),
    ).toBe(2110);
  });
});

describe("layoutModeForWidth", () => {
  it("uses the 768px sidebar breakpoint on innerWidth", () => {
    expect(layoutModeForWidth(390)).toBe("narrow");
    expect(layoutModeForWidth(767)).toBe("narrow");
    expect(layoutModeForWidth(LAYOUT_WIDE_MIN_PX)).toBe("wide");
    expect(layoutModeForWidth(980)).toBe("wide");
  });
});

describe("readAppViewportBox", () => {
  it("uses visual height for the URL bar, width from innerWidth", () => {
    expect(
      readAppViewportBox(
        { height: 640, width: 390, offsetTop: 48, offsetLeft: 0, scale: 1 },
        { innerHeight: 800, innerWidth: 390 },
      ),
    ).toEqual({
      height: 640,
      width: 390,
      offsetTop: 48,
      offsetLeft: 0,
      zoomed: false,
      pageZoom: false,
      desktopSite: false,
    });
  });

  it("Android Desktop site: innerWidth layout (sidebar), not the visual phone slice", () => {
    expect(
      readAppViewportBox(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.4 },
        { innerHeight: 1700, innerWidth: 980 },
        { width: 390, height: 844 },
      ),
    ).toEqual({
      height: 2110,
      width: 980,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: true,
      pageZoom: false,
      desktopSite: true,
    });
    expect(layoutModeForWidth(980)).toBe("wide");
  });

  it("Desktop site pinch uses the full layout height so the glass is not short", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    const screen = { width: 390, height: 844 };
    expect(
      readAppViewportBox(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.42 },
        win,
        screen,
      ),
    ).toMatchObject({ pageZoom: false, desktopSite: true, width: 980 });
    expect(
      readAppViewportBox(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.6 },
        win,
        screen,
      ),
    ).toEqual({
      height: 1700,
      width: 980,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: true,
      pageZoom: true,
      desktopSite: true,
    });
  });

  it("Desktop site zoom-out restores locked PC chrome", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    const screen = { width: 390, height: 844 };
    const visual = { height: 844, width: 390, offsetTop: 0, offsetLeft: 0 };
    expect(readAppViewportBox({ ...visual, scale: 0.42 }, win, screen).pageZoom).toBe(false);
    expect(readAppViewportBox({ ...visual, scale: 0.6 }, win, screen).pageZoom).toBe(true);
    expect(readAppViewportBox({ ...visual, scale: 0.42 }, win, screen)).toMatchObject({
      pageZoom: false,
      desktopSite: true,
      width: 980,
    });
  });

  it("unfixed Desktop site is at least the camera CSS height (no black gap)", () => {
    const win = { innerHeight: 1700, innerWidth: 980 };
    const screen = { width: 390, height: 844 };
    expect(
      shouldUnfixShell(
        { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.42 },
        win,
        screen,
      ),
    ).toBe(false);
    const box = readAppViewportBox(
      { height: 844, width: 390, offsetTop: 0, offsetLeft: 0, scale: 0.48 },
      win,
      screen,
    );
    expect(box.pageZoom).toBe(true);
    expect(box.height).toBeGreaterThanOrEqual(1700);
    expect(box.height).toBeGreaterThanOrEqual(844 / 0.48);
  });

  it("Desktop site at scale 1 keeps the locked 980 PC chrome", () => {
    expect(
      readAppViewportBox(
        { height: 1688, width: 980, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 1688, innerWidth: 980 },
        { width: 390, height: 844 },
      ),
    ).toEqual({
      height: 1688,
      width: 980,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: false,
      pageZoom: false,
      desktopSite: true,
    });
  });

  it("pinch-in: keep innerWidth, do not size chrome to the visual slice", () => {
    expect(
      readAppViewportBox(
        { height: 320, width: 195, offsetTop: 40, offsetLeft: 80, scale: 2 },
        { innerHeight: 800, innerWidth: 390 },
        { width: 390, height: 844 },
      ),
    ).toEqual({
      height: 800,
      width: 390,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: true,
      pageZoom: true,
      desktopSite: false,
    });
  });

  it("follows innerWidth if a browser also shrinks it during pinch (no freeze)", () => {
    expect(
      readAppViewportBox(
        { height: 200, width: 180, offsetTop: 0, offsetLeft: 0, scale: 2 },
        { innerHeight: 400, innerWidth: 180 },
      ),
    ).toEqual({
      height: 400,
      width: 180,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: true,
      pageZoom: true,
      desktopSite: false,
    });
  });

  it("Ctrl+/- follows innerWidth — does not recover outerWidth", () => {
    expect(
      readAppViewportBox(
        { height: 650, width: 1280, offsetTop: 0, offsetLeft: 0, scale: 1 },
        { innerHeight: 650, innerWidth: 1280, outerWidth: 1920, outerHeight: 1080 },
        { width: 1920, height: 1080 },
      ),
    ).toEqual({
      height: 650,
      width: 1280,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: false,
      pageZoom: false,
      desktopSite: false,
    });
  });

  it("pinch-out with matching visual size still flags camera zoom", () => {
    expect(
      readAppViewportBox(
        { height: 1600, width: 2400, offsetTop: 0, offsetLeft: 0, scale: 0.5 },
        { innerHeight: 1600, innerWidth: 2400 },
        { width: 1920, height: 1080 },
      ),
    ).toEqual({
      height: 1600,
      width: 2400,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: true,
      pageZoom: true,
      desktopSite: false,
    });
  });

  it("falls back to the window when visualViewport is missing", () => {
    expect(readAppViewportBox(null, { innerHeight: 900, innerWidth: 1280 }, { width: 1920, height: 1080 })).toEqual({
      height: 900,
      width: 1280,
      offsetTop: 0,
      offsetLeft: 0,
      zoomed: false,
      pageZoom: false,
      desktopSite: false,
    });
  });
});

describe("applyAppViewportBox", () => {
  it("writes pixel CSS variables the shell lock reads", () => {
    const stored: Record<string, string> = {};
    const attrs: Record<string, string> = {};
    const style = {
      setProperty(name: string, value: string) {
        stored[name] = value;
      },
    } as CSSStyleDeclaration;
    applyAppViewportBox(
      style,
      { height: 640, width: 390, offsetTop: 48, offsetLeft: 0, zoomed: false, pageZoom: false, desktopSite: false },
      {
        setAttribute(name, value) {
          attrs[name] = value;
        },
        removeAttribute(name) {
          delete attrs[name];
        },
      },
    );
    expect(stored).toEqual({
      "--app-height": "640px",
      "--app-width": "390px",
      "--app-offset-top": "48px",
      "--app-offset-left": "0px",
      "--app-layout-width": "390px",
    });
    expect(attrs[APP_LAYOUT_ATTR]).toBe("narrow");
    expect(attrs[APP_COMPACT_ATTR]).toBe("1");
    expect(attrs[BROWSER_ZOOM_ATTR]).toBeUndefined();
    expect(attrs[DESKTOP_SITE_ATTR]).toBeUndefined();
    expect(attrs[PAGE_ZOOM_ATTR]).toBeUndefined();
    expect(attrs["data-viewport-zoom"]).toBeUndefined();
  });

  it("marks wide layout and native camera zoom (unfix the shell)", () => {
    const attrs: Record<string, string> = {};
    const style = { setProperty() {} } as unknown as CSSStyleDeclaration;
    applyAppViewportBox(
      style,
      { height: 900, width: 1280, offsetTop: 0, offsetLeft: 0, zoomed: true, pageZoom: true, desktopSite: false },
      {
        setAttribute(name, value) {
          attrs[name] = value;
        },
        removeAttribute(name) {
          delete attrs[name];
        },
      },
    );
    expect(attrs[APP_LAYOUT_ATTR]).toBe("wide");
    expect(attrs[APP_COMPACT_ATTR]).toBeUndefined();
    expect(attrs[BROWSER_ZOOM_ATTR]).toBe("1");
    expect(attrs[DESKTOP_SITE_ATTR]).toBeUndefined();
    expect(attrs[PAGE_ZOOM_ATTR]).toBeUndefined();
    expect(attrs["data-viewport-zoom"]).toBeUndefined();
  });

  it("marks Desktop site without unfixing the PC chrome", () => {
    const attrs: Record<string, string> = {};
    const style = { setProperty() {} } as unknown as CSSStyleDeclaration;
    applyAppViewportBox(
      style,
      { height: 1688, width: 980, offsetTop: 0, offsetLeft: 0, zoomed: false, pageZoom: false, desktopSite: true },
      {
        setAttribute(name, value) {
          attrs[name] = value;
        },
        removeAttribute(name) {
          delete attrs[name];
        },
      },
    );
    expect(attrs[APP_LAYOUT_ATTR]).toBe("wide");
    expect(attrs[BROWSER_ZOOM_ATTR]).toBeUndefined();
    expect(attrs[DESKTOP_SITE_ATTR]).toBe("1");
  });
});

describe("syncAppViewport", () => {
  it("follows innerWidth across a pinch that also shrinks the layout viewport", () => {
    const stored: Record<string, string> = {};
    const attrs: Record<string, string> = {};
    const root = {
      style: {
        setProperty(name: string, value: string) {
          stored[name] = value;
        },
      } as CSSStyleDeclaration,
      setAttribute(name: string, value: string) {
        attrs[name] = value;
      },
      removeAttribute(name: string) {
        delete attrs[name];
      },
    };
    syncAppViewport(
      root,
      { height: 800, width: 390, offsetTop: 0, offsetLeft: 0, scale: 1 },
      { innerHeight: 800, innerWidth: 390 },
    );
    syncAppViewport(
      root,
      { height: 200, width: 180, offsetTop: 10, offsetLeft: 20, scale: 2 },
      { innerHeight: 400, innerWidth: 180 },
    );
    expect(stored["--app-width"]).toBe("180px");
    expect(stored["--app-height"]).toBe("400px");
    expect(stored["--app-offset-left"]).toBe("0px");
    expect(attrs[BROWSER_ZOOM_ATTR]).toBe("1");
    expect(attrs[PAGE_ZOOM_ATTR]).toBeUndefined();
  });
});

describe("viewportLockBootstrapScript", () => {
  it("embeds the same zoom and layout thresholds as the TS helpers", () => {
    const src = viewportLockBootstrapScript();
    expect(src).toContain(String(VIEWPORT_ZOOM_IN_SCALE));
    expect(src).toContain(String(VIEWPORT_ZOOM_IN_WIDTH_RATIO));
    expect(src).toContain(String(LAYOUT_WIDE_MIN_PX));
    expect(src).toContain(String(LAYOUT_COMPACT_MAX_PX));
    expect(src).toContain("data-app-layout");
    expect(src).toContain("data-browser-zoom");
    expect(src).toContain("data-desktop-site");
    expect(src).toContain("window.screen");
    expect(src).toContain(String(DESKTOP_SITE_LAYOUT_MIN_PX));
    expect(src).toContain(String(PHONE_SCREEN_SHORT_MAX_PX));
    expect(src).toContain("--app-layout-width");
    expect(src).toContain("removeAttribute");
    expect(src).toContain("data-page-zoom");
    expect(src).toContain("data-viewport-zoom");
  });
});

describe("rectRelativeToBox", () => {
  it("maps a visual-viewport rect into a containing block", () => {
    expect(
      rectRelativeToBox(
        { top: 120, left: 80, bottom: 160, right: 280, width: 200, height: 40 },
        { top: 40, left: 20 },
      ),
    ).toEqual({ top: 80, left: 60, bottom: 120, right: 260, width: 200, height: 40 });
  });
});

describe("native viewport contract", () => {
  it("allows native pinch / desktop-site scale (no user-scalable=no)", () => {
    const src = fs.readFileSync(path.resolve(__dirname, "../app/layout.tsx"), "utf8");
    expect(src).toContain("userScalable: true");
    expect(src).toContain("maximumScale: 5");
    expect(src).toContain("minimumScale: 0.25");
  });

  it("unfixes only pinch; Desktop site keeps locked PC chrome", () => {
    const src = fs.readFileSync(path.resolve(__dirname, "../app/globals.css"), "utf8");
    expect(src).toContain('html[data-browser-zoom="1"]');
    expect(src).toContain('html[data-desktop-site="1"]');
    expect(src).toContain("[data-app-main]");
    expect(src).toContain("[data-app-columns]");
    expect(src).toMatch(/html\[data-desktop-site="1"\] \[data-app-main\]\s*\{[^}]*overflow-y:\s*auto/);
    expect(src).toMatch(/html\[data-desktop-site="1"\] \[data-app-main\]\s*\{[^}]*touch-action:\s*pan-y/);
    expect(src).toMatch(/html\[data-browser-zoom="1"\] \[data-app-main\]\s*\{[^}]*overflow:\s*visible/);
    expect(src).toContain("min-height: var(--app-height, 100dvh)");
    expect(src).toContain("--app-shell-min-height");
    expect(src).toContain("min-height: var(--app-shell-min-height, var(--app-height, 100dvh))");
    expect(src).not.toMatch(/html\[data-desktop-site="1"\][^{]*\{[^}]*min-width:\s*980px/);
    expect(src).toContain('html[data-desktop-site="1"]:not([data-browser-zoom="1"]) .app-shell-glass');
    expect(src).not.toMatch(/html\[data-page-zoom/);
  });

  it("bootstrap pinch uses a Desktop site baseline, not absolute scale 1", () => {
    const src = viewportLockBootstrapScript();
    expect(src).toContain("desktopBaselineScale");
    expect(src).toContain("desktopBaselineVisualWidth");
    expect(src).toContain("desktopUnfixed");
    expect(src).toContain(String(DESKTOP_SITE_PINCH_UP));
    expect(src).toContain(String(DESKTOP_SITE_PINCH_DOWN));
    expect(src).toContain(String(DESKTOP_SITE_RELOCK_UP));
    expect(src).toContain(String(DESKTOP_SITE_RELOCK_DOWN));
    expect(src).toContain("Math.max(ih,chromeH)");
  });
});
