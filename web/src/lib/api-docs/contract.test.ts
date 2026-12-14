import { describe, expect, it } from "vitest";
import { DOCUMENTED_ENDPOINTS } from "./endpoints";
import { exampleCreateUser, exampleDeleteUser, type ExampleLang } from "./examples";

describe("public API documentation", () => {
  it.each(["curl", "python", "javascript", "php"] as ExampleLang[])("documents both required mutation headers in %s", (lang) => {
    expect(exampleCreateUser(lang, "https://panel.example.test")).toContain("Idempotency-Key");
    const deletion = exampleDeleteUser(lang, "https://panel.example.test");
    expect(deletion).toContain("Idempotency-Key");
    expect(deletion).toContain("If-Match");
    expect(deletion).toContain("ETag");
  });

  it("only lists the native disconnect route and distinguishes pending operations", () => {
    expect(DOCUMENTED_ENDPOINTS.some((endpoint) => endpoint.path.includes("{session_id}/disconnect"))).toBe(false);
    expect(DOCUMENTED_ENDPOINTS.find((endpoint) => endpoint.path === "/api/v1/sessions/disconnect")?.response)
      .toMatchObject({ accepted: false, pending: true });
  });
});
