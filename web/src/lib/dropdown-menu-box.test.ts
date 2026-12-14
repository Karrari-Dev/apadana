import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  DROPDOWN_MENU_CAP_PX,
  dropdownMenuLayout,
  readMenuViewport,
  triggerRectForFixed,
} from "@/lib/dropdown-menu-box";

describe("readMenuViewport", () => {
  it("uses visual size in fixed space (origin 0,0), not layout offsets", () => {
    expect(
      readMenuViewport(
        { offsetTop: 40, offsetLeft: 0, width: 390, height: 700 },
        { innerWidth: 390, innerHeight: 844 },
      ),
    ).toEqual({ top: 0, left: 0, width: 390, height: 700 });
  });

  it("falls back to innerWidth / innerHeight", () => {
    expect(readMenuViewport(null, { innerWidth: 1280, innerHeight: 800 })).toEqual({
      top: 0,
      left: 0,
      width: 1280,
      height: 800,
    });
  });
});

describe("dropdownMenuLayout", () => {
  const phone = { top: 0, left: 0, width: 390, height: 844 };

  it("opens below when there is room", () => {
    const box = dropdownMenuLayout(
      { top: 120, left: 16, bottom: 164, right: 374, width: 358, height: 44 },
      phone,
    );
    expect(box.openUp).toBe(false);
    expect(box.top).toBe(168);
    expect(box.maxHeight).toBe(DROPDOWN_MENU_CAP_PX);
    expect(box.minWidth).toBe(358);
  });

  it("flips up near the bottom of a phone and stays inside the camera", () => {
    const box = dropdownMenuLayout(
      { top: 720, left: 16, bottom: 764, right: 374, width: 358, height: 44 },
      phone,
    );
    expect(box.openUp).toBe(true);
    expect(box.top).toBeGreaterThanOrEqual(8);
    expect(box.top + box.maxHeight).toBeLessThanOrEqual(764);
    expect(box.maxHeight).toBeGreaterThanOrEqual(120);
    expect(box.maxHeight).toBeLessThan(phone.height);
  });

  it("does not paint the menu below a short visual viewport", () => {
    const view = { top: 0, left: 0, width: 390, height: 400 };
    const box = dropdownMenuLayout(
      { top: 200, left: 12, bottom: 244, right: 378, width: 366, height: 44 },
      view,
    );
    expect(box.top + box.maxHeight).toBeLessThanOrEqual(view.height - 4);
  });
});

describe("triggerRectForFixed", () => {
  it("keeps a Desktop Site field under itself instead of clamping to camera origin", () => {
    const visual = { offsetTop: 0, offsetLeft: 590, width: 390, height: 700 };
    const layoutRect = { top: 200, left: 620, bottom: 244, right: 900, width: 280, height: 44 };
    const trigger = triggerRectForFixed(layoutRect, visual);
    const view = readMenuViewport(visual, { innerWidth: 980, innerHeight: 844 });
    const box = dropdownMenuLayout(trigger, view);
    const yanked = dropdownMenuLayout(layoutRect, view);
    expect(trigger.left).toBe(30);
    expect(box.left).toBe(30);
    expect(yanked.left).not.toBe(30);
  });
});

describe("dropdown-select camera follow", () => {
  it("positions with visualViewport and does not fight finger-scroll", () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, "../components/ui/dropdown-select.tsx"),
      "utf8",
    );
    expect(src).toContain("dropdownMenuLayout");
    expect(src).toContain("readMenuViewport");
    expect(src).toContain("triggerRectForFixed");
    expect(src).toContain("portalled = true");
    expect(src).toContain("window.visualViewport");
    expect(src).not.toContain('visualViewport?.addEventListener("scroll"');
    expect(src).toContain("touch-pan-y");
  });
});
