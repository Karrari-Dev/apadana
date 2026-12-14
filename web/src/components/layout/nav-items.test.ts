import { describe, expect, it } from "vitest";
import { visibleNavItems } from "@/components/layout/nav-items";

const ADMIN = ["admin.full"];

describe("API navigation", () => {
  it("keeps API navigation permission checks", () => {
    const hrefs = visibleNavItems(["users.read", "stats.read"], "reseller").map((item) => item.href);
    expect(hrefs).not.toContain("/api-docs");
    expect(hrefs).not.toContain("/api-keys");
  });

  it("lists API docs and API keys in the sidebar for an authorized account", () => {
    const hrefs = visibleNavItems(ADMIN).map((item) => item.href);
    expect(hrefs).toContain("/api-docs");
    expect(hrefs).toContain("/api-keys");
    expect(hrefs).toContain("/dashboard");
    expect(hrefs).toContain("/settings");
  });

  it("opens only the scoped Overview and user pages for a reseller", () => {
    const hrefs = visibleNavItems(["users.read", "users.write"], "reseller").map((item) => item.href);
    expect(hrefs).toContain("/users");
    expect(hrefs).toContain("/sessions");
    expect(hrefs[0]).toBe("/dashboard");
    expect(hrefs).not.toContain("/traffic");
    expect(hrefs).not.toContain("/nodes");
    expect(hrefs).not.toContain("/resellers");
  });

  it("shows settings for a reseller role even without settings.read", () => {
    const hrefs = visibleNavItems(["users.read", "users.write", "stats.read"], "reseller").map(
      (item) => item.href,
    );
    expect(hrefs).toContain("/settings");
    expect(hrefs).not.toContain("/resellers");
  });
});
