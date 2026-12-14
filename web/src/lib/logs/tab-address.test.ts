import { describe, expect, it } from "vitest";
import { logTabAddress, logTabFromSearch } from "@/lib/logs/tab-address";

describe("log tab address", () => {
  it("reads the audit tab from the query", () => {
    expect(logTabFromSearch("?tab=audit")).toBe("audit");
    expect(logTabFromSearch("")).toBe("events");
    expect(logTabFromSearch("?tab=events")).toBe("events");
  });

  it("switches the address without a route change", () => {
    expect(logTabAddress("/logs/?page=2", "audit")).toBe("/logs/?page=2&tab=audit");
    expect(logTabAddress("/logs/?tab=audit&action=auth.login&page=2", "events")).toBe("/logs/");
    expect(logTabAddress("/logs/?tab=audit&kept=1", "events")).toBe("/logs/?kept=1");
  });
});
