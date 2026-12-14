import { describe, expect, it } from "vitest";

import { isAlreadyOnAdminLogin, normalizeRoutePath } from "./static-ui";

describe("normalizeRoutePath", () => {
  it("strips trailing slashes and query", () => {
    expect(normalizeRoutePath("/login/")).toBe("/login");
    expect(normalizeRoutePath("/kako/login/?x=1")).toBe("/kako/login");
    expect(normalizeRoutePath("/")).toBe("/");
  });
});

describe("isAlreadyOnAdminLogin", () => {
  it("matches prefixed bookmarkable login", () => {
    expect(isAlreadyOnAdminLogin("/kako/login/", "/kako/login")).toBe(true);
    expect(isAlreadyOnAdminLogin("/kako/login", "/kako/login/")).toBe(true);
  });

  it("matches bootstrap-stripped /login used by static UI", () => {
    expect(isAlreadyOnAdminLogin("/login/", "/kako/login")).toBe(true);
    expect(isAlreadyOnAdminLogin("/login", "/kako/login")).toBe(true);
  });

  it("does not treat dashboard as login", () => {
    expect(isAlreadyOnAdminLogin("/dashboard/", "/kako/login")).toBe(false);
    expect(isAlreadyOnAdminLogin("/kako/dashboard/", "/kako/login")).toBe(false);
  });
});
