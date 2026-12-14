import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(new URL("./reseller-table.module.css", import.meta.url), "utf8");
const table = readFileSync(new URL("./reseller-table.tsx", import.meta.url), "utf8");
const page = readFileSync(new URL("./resellers-page-content.tsx", import.meta.url), "utf8");

describe("resellers switch on narrow screens", () => {
  it("keeps the existing switch in the same row as the menu and metrics", () => {
    expect(page).toContain("<UserActiveToggle");
    expect(table).toMatch(/className=\{styles\.actions\}>\s*\{renderActions\(item\)\}/);
    expect(table).not.toContain("<tr className={styles.details}");
  });

  it("uses the shared Users switch tokens, scrolls only its own table region, and keeps actions on one line on narrow screens", () => {
    expect(css).toContain('box-shadow: var(--apd-neo-switch-track)');
    expect(css).toContain('box-shadow: var(--apd-neo-switch-thumb)');
    expect(css).toContain("table-layout: auto");
    expect(css).toMatch(/\.frame\s*\{[^}]*max-inline-size:\s*100%;[^}]*overflow-x:\s*auto;/);
    expect(css).not.toMatch(/:nth-child.*display:\s*none/);
    expect(css).toMatch(/\.actions \{[^}]*flex-wrap: nowrap/);
    expect(css).toMatch(/@media \(pointer: coarse\)[\s\S]*block-size: 44px/);
  });
});
