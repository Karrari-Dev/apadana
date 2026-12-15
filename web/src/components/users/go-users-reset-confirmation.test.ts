import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const page = readFileSync(new URL("./go-users-page.tsx", import.meta.url), "utf8");

describe("single user traffic reset confirmation", () => {
  it("uses the same confirmation for edit and row actions without submitting early", () => {
    expect(page).toMatch(/onResetTraffic=\{form === "create" \? undefined : async \(\) => \{[^}]*setResetUser\(form\)/);
    expect(page).toMatch(/onSelect=\{\(\) => setResetUser\(byID\.get\(row\.original\.id\)!\)\}/);
    expect(page.match(/goUsersApi\.reset\(/g)).toHaveLength(1);
    expect(page).toMatch(/open=\{Boolean\(resetUser\)\}[^\n]*onClick=\{\(\) => void confirmTrafficReset\(\)\}/);
  });

  it("locks synchronous repeat confirmation and keeps the existing edit open", () => {
    const reset = page.slice(page.indexOf("async function confirmTrafficReset()"), page.indexOf("async function submit("));
    expect(reset).toMatch(/busy \|\| resetInFlight\.current\) return;/);
    expect(reset.indexOf("resetInFlight.current = true")).toBeLessThan(reset.indexOf("await goUsersApi.reset"));
    expect(reset).toMatch(/finally\s*\{\s*resetInFlight\.current = false/);
    expect(reset).not.toContain("setForm(null)");
    expect(reset).toContain("{ ...current, revision: updated.revision }");
  });
});
