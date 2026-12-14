import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { PANEL_VERSION } from "@/lib/version";
import { AuthFooter, PROJECT_URL } from "./auth-footer";

describe("AuthFooter", () => {
  it("links the project on GitHub in a new tab and shows the version under it", () => {
    const html = renderToStaticMarkup(createElement(AuthFooter));
    expect(PROJECT_URL).toBe("https://github.com/Karrari-Dev/apadana");
    expect(html).toContain('href="https://github.com/Karrari-Dev/apadana"');
    expect(html).toContain('target="_blank"');
    expect(html).toContain('rel="noopener noreferrer"');
    expect(html).toContain(">GitHub<");
    expect(html.indexOf("GitHub")).toBeLessThan(html.indexOf("v" + PANEL_VERSION));
  });
});
