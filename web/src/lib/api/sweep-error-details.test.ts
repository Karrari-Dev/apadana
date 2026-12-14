import { afterEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "@/lib/api/client";

afterEach(() => {
  vi.unstubAllGlobals();
});

function reply(status: number, detail: string) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ detail }), { status, headers: { "content-type": "application/json" } })));
}

describe("Go error details from this sweep reach the user as readable text", () => {
  it.each([
    [400, "L2TP password cannot start with @", "The L2TP password cannot start with @"],
    [409, "reseller limit reached", "This is outside the reseller limits"],
    [400, "ALLOCATION_CAP_REQUIRES_POOL", "Set a traffic pool before enabling the allocation cap."],
  ])("%s %s", async (status, detail, shown) => {
    reply(status, detail);
    await expect(apiFetch("/api/v1/users", { method: "POST", body: "{}" })).rejects.toThrow(shown);
  });
  it.each(["ALLOCATION_CAP_UNLIMITED_EXISTING", "ALLOCATION_CAP_POOL_TOO_SMALL"])("%s is not shown as a raw code", async (detail) => {
    reply(400, detail);
    const err = await apiFetch("/api/v1/resellers/1", { method: "PATCH", body: "{}" }).catch((e: Error) => e);
    expect((err as Error).message).not.toBe(detail);
    expect((err as Error).message).not.toMatch(/^resellers\./);
  });
});
