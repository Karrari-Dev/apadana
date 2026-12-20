
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { waitForPanelPath, waitForPanelReconnect } from "@/lib/wait-for-ui";
const origin = "https://panel.invalid:3000";
const crossLogin = "https://panel.invalid:8443/new-admin/login/";
const sameLogin = `${origin}/new-admin/login/`;
const html = '<!doctype html><html><head><script>window.__APADANA_PUBLIC_PREFIX__="new-admin"</script></head><body>fixture login</body></html>';
const fetchMock = vi.fn();
function opaque() { return { type: "opaque", status: 0, ok: false } as Response; }
function page(body = html, status = 200, type = "text/html") {
  return new Response(body, { status, headers: { "content-type": type } });
}
function publicOk() { return new Response("{}", { status: 200, headers: { "content-type": "application/json" } }); }
async function finish(promise: Promise<boolean>, ms = 500) {
  await vi.advanceTimersByTimeAsync(ms);
  return promise;
}
beforeEach(() => {
  vi.useFakeTimers(); fetchMock.mockReset();
  vi.stubGlobal("window", { location: { origin, hostname: "panel.invalid", protocol: "https:", port: "3000" }, setTimeout });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("PLAN_P4_KC03_regression actual login readiness", () => {
  it("does not accept successful public API plus an unreadable opaque login", async () => {
    fetchMock.mockImplementation(async (input: string, options: RequestInit) => {
      if (input.endsWith("/api/v1/settings/panel/public")) return publicOk();
      expect(input).toBe(crossLogin);
      if (options.mode === "cors") throw new TypeError("fixture login CORS failure");
      expect(options.mode).toBe("no-cors");
      return opaque();
    });
    expect(await finish(waitForPanelPath(crossLogin, 350, 50))).toBe(false);
    expect(fetchMock.mock.calls.filter(([url, options]) => url === crossLogin && options.mode === "cors").length).toBeGreaterThan(1);
  });
  it("keeps polling after opaque reachability and succeeds only after readable login HTML", async () => {
    let loginReadable = false;
    fetchMock.mockImplementation(async (input: string, options: RequestInit) => {
      if (input.endsWith("/api/v1/settings/panel/public")) return publicOk();
      if (options.mode === "no-cors") return opaque();
      if (!loginReadable) throw new TypeError("fixture login CORS failure");
      return page();
    });
    let settled = false;
    const result = waitForPanelPath(crossLogin, 1_000, 50).then(value => { settled = true; return value; });
    await vi.advanceTimersByTimeAsync(160);
    expect(settled).toBe(false);
    loginReadable = true;
    await vi.advanceTimersByTimeAsync(100);
    await expect(result).resolves.toBe(true);
    expect(fetchMock.mock.calls.some(([url, options]) => url === crossLogin && options.mode === "cors")).toBe(true);
  });
  it("preserves successful CORS-readable public API and bootstrapped login HTML", async () => {
    fetchMock.mockImplementation(async (input: string) => input.endsWith("/api/v1/settings/panel/public") ? publicOk() : page());
    expect(await finish(waitForPanelPath(crossLogin, 350, 50))).toBe(true);
    expect(fetchMock.mock.calls.every(([, options]) => options.mode === "cors")).toBe(true);
  });
  it.each([
    ["HTTP 404", () => page("fixture missing", 404)],
    ["JSON error", () => page('{"detail":"Not Found"}', 200, "application/json")],
    ["non-HTML text", () => page("fixture upstream not ready", 200, "text/plain")],
  ] as const)("keeps readable %s login responses unready", async (_label, login) => {
    fetchMock.mockImplementation(async (input: string) => input.endsWith("/api/v1/settings/panel/public") ? publicOk() : login());
    expect(await finish(waitForPanelPath(crossLogin, 350, 50))).toBe(false);
  });
  it("requires successful public API before trying cross-origin login", async () => {
    fetchMock.mockResolvedValue(page("fixture unavailable", 503));
    expect(await finish(waitForPanelPath(crossLogin, 350, 50))).toBe(false);
    expect(fetchMock.mock.calls.every(([url]) => url.endsWith("/api/v1/settings/panel/public"))).toBe(true);
  });
  it("preserves same-origin bootstrap success and missing-bootstrap rejection", async () => {
    fetchMock.mockImplementation(async () => page());
    expect(await finish(waitForPanelPath(sameLogin, 350, 50))).toBe(true);
    fetchMock.mockImplementation(async () => page("<!doctype html><html><body>fixture warming</body></html>"));
    expect(await finish(waitForPanelPath(sameLogin, 350, 50))).toBe(false);
  });
  it("retains the stricter port reconnect control for HTTP error plus opaque reachability", async () => {
    fetchMock.mockImplementation(async (_input: string, options: RequestInit) => options.mode === "no-cors" ? opaque() : page("fixture unavailable", 502));
    const outcome = waitForPanelReconnect([8443], 350, 50);
    await vi.advanceTimersByTimeAsync(500);
    await expect(outcome).resolves.toEqual({ ready: false });
    expect(fetchMock.mock.calls.some(([, options]) => options.mode === "no-cors")).toBe(true);
  });
});

describe("cleared panel path readiness", () => {
  it("accepts valid root settings HTML without __APADANA_PUBLIC_PREFIX__ when path prefix is cleared", async () => {
    const rootSettings = `${origin}/settings/`;
    fetchMock.mockImplementation(async () => page("<!doctype html><html><body>settings</body></html>"));
    expect(await finish(waitForPanelPath(rootSettings, 350, 50))).toBe(true);
  });
});
