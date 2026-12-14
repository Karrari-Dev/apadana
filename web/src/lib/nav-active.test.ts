import { describe, expect, it } from "vitest";
import { isNavItemActive } from "./nav-active";

describe("Overview navigation in the exported UI", () => {
  it.each(["/", "/dashboard", "/dashboard/"])("marks %s as Overview", (path) => {
    expect(isNavItemActive(path, "/dashboard")).toBe(true);
  });

  it.each(["/dashboard-extra", "/dashboard/users"])("keeps unrelated %s inactive", (path) => {
    expect(isNavItemActive(path, "/dashboard")).toBe(false);
  });
});
