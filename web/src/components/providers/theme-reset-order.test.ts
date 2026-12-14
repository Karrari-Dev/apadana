import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminThemePublic, AdminThemeUpdate } from "@/types/api";
import type { ThemePack } from "./theme-fx";

const actor = vi.hoisted(() => ({ role: "owner", id: 1, signedIn: true }));
const local = vi.hoisted(() => ({ pack: {
  kind: "apadana-theme" as const, version: 1 as const, light: {}, dark: {},
} as AdminThemeUpdate }));
const api = vi.hoisted(() => ({
  owner: { update: vi.fn(), reset: vi.fn() }, reseller: { update: vi.fn(), reset: vi.fn() },
}));
vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: { updateTheme: api.owner.update, resetTheme: api.owner.reset },
  resellersApi: { updatePanelTheme: api.reseller.update, resetPanelTheme: api.reseller.reset },
}));
vi.mock("@/lib/auth/session", () => ({
  hasSession: () => actor.signedIn, getStoredAdmin: () => ({ id: actor.id, role: actor.role }),
}));
vi.mock("@/lib/auth/query-cache", () => ({ currentActorCacheKey: () => actor.signedIn ? `${actor.role}:${actor.id}` : "anon" }));
vi.mock("@/lib/ui-mode", () => ({ isSubscriptionUiMode: () => false }));
vi.mock("@/components/providers/theme-fx", () => ({
  THEME_PACK_KIND: "apadana-theme", THEME_PACK_VERSION: 1,
  exportThemePack: () => structuredClone(local.pack),
  applyThemePack: (pack: ThemePack) => { local.pack = structuredClone(pack) as AdminThemeUpdate; },
  withThemePersistSuppressed: (run: () => void) => run(),
  paintThemeColors: vi.fn(),
  readPrimaryTextColor: () => null, readMutedTextColor: () => null,
  readAccentColor: () => null, readAccent2Color: () => null,
}));

type Role = "owner" | "reseller";
type Request = { payload: AdminThemeUpdate; role: Role; actor: string; settled: boolean; succeed: () => void; fail: (error: Error) => void };
let sync: typeof import("./theme-sync");
let server: AdminThemePublic;
let requests: Request[];
let resetActors: string[];
let commits: Array<{ operation: "PUT" | "RESET"; role: Role }>;
const errors = vi.fn();
function theme(selection: number, accent?: string): AdminThemePublic {
  return { kind: "apadana-theme", version: 1,
    light: { accent: accent ?? "#" + selection.toString(16).padStart(6, "0") }, dark: {} };
}
function resetValue(role: Role) {
  return role === "reseller" ? theme(73, "#663399") : theme(100);
}
function receivePut(role: Role, input: AdminThemeUpdate): Promise<AdminThemePublic> {
  const payload = structuredClone(input);
  return new Promise((resolve, reject) => {
    const request: Request = {
      payload, role, actor: `${actor.role}:${actor.id}`, settled: false,
      succeed() {
        expect(request.settled).toBe(false); request.settled = true;
        server = structuredClone(payload);
        commits.push({ operation: "PUT", role }); resolve(structuredClone(server));
      },
      fail(error) { expect(request.settled).toBe(false); request.settled = true; reject(error); },
    };
    requests.push(request);
  });
}
async function drain() { for (let n = 0; n < 12; n++) await Promise.resolve(); }
async function finishPutsNewestAdmittedFirst(total: number) {
  for (let n = 0; n < total; n++) {
    await drain();
    const pending = requests.filter((request) => !request.settled);
    expect(pending.length).toBeGreaterThan(0);
    pending.at(-1)!.succeed();
  }
  await drain();
}
function expectOnlyActorEndpoints(role: Role) {
  const other = role === "owner" ? api.reseller : api.owner;
  expect(other.update).not.toHaveBeenCalled(); expect(other.reset).not.toHaveBeenCalled();
}
beforeEach(async () => {
  vi.useFakeTimers(); vi.resetAllMocks(); vi.resetModules();
  actor.role = "owner"; actor.id = 1; actor.signedIn = true;
  local.pack = { ...theme(40, "#2288aa") };
  server = theme(60, "#112233"); requests = []; commits = []; resetActors = [];
  const storage = new Map<string, string>();
  vi.stubGlobal("window", { localStorage: {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => { storage.set(key, value); },
    removeItem: (key: string) => { storage.delete(key); },
  } });
  for (const role of ["owner", "reseller"] as const) {
    api[role].update.mockImplementation((payload: AdminThemeUpdate) => receivePut(role, payload));
    api[role].reset.mockImplementation(async () => {
      resetActors.push(`${actor.role}:${actor.id}`);
      server = resetValue(role); commits.push({ operation: "RESET", role }); return structuredClone(server);
    });
  }
  sync = await import("./theme-sync");
  sync.setThemePersistErrorHandler(errors);
});
afterEach(() => {
  sync.setThemePersistErrorHandler(null);
  vi.clearAllTimers(); vi.useRealTimers(); vi.unstubAllGlobals();
});

describe("P4-KC02 pack PUT/reset commit order", () => {
  it("never admits old accepted PUT/reset work under a replacement actor", async () => {
    const first = sync.importThemePackToPanel(theme(20, "#111111"));
    await drain(); expect(requests).toHaveLength(1);
    const second = sync.importThemePackToPanel(theme(30, "#222222"));
    const reset = sync.resetThemeOnPanel().then(() => undefined, () => undefined);
    await drain();
    actor.id = 2;
    requests[0].succeed(); await drain();
    for (let n = 0; n < 3; n++) {
      const pending = requests.find((request) => !request.settled);
      if (!pending) break;
      pending.succeed(); await drain();
    }
    await Promise.all([first, second, reset]);
    expect([...requests.map((request) => request.actor), ...resetActors].every((identity) => identity === "owner:1")).toBe(true);
  });
  it("still admits queued PUTs normally when the actor is unchanged", async () => {
    const first = sync.importThemePackToPanel(theme(20, "#111111"));
    const second = sync.importThemePackToPanel(theme(30, "#222222"));
    await drain(); expect(requests.length).toBeGreaterThan(0);
    requests[0].succeed(); await drain();
    expect(requests).toHaveLength(2);
    requests[1].succeed(); await Promise.all([first, second]);
    expect(requests.map((request) => request.actor)).toEqual(["owner:1", "owner:1"]);
    expect(server.light.accent).toBe("#222222");
    expect(errors).not.toHaveBeenCalled();
  });
  for (const role of ["owner", "reseller"] as const) {
    it(`${role}: reset remains final after an already-running debounced pack PUT`, async () => {
      actor.role = role;
      sync.scheduleThemePackPersist();
      await vi.advanceTimersByTimeAsync(500);
      expect(requests).toHaveLength(1);
      const reset = sync.resetThemeOnPanel();
      await drain();
      requests[0].succeed();
      await reset; await drain();
      expect(server).toEqual(resetValue(role));
      expect(commits.at(-1)).toEqual({ operation: "RESET", role });
      expect(local.pack.light).toEqual(resetValue(role).light);
      expectOnlyActorEndpoints(role);
    });
    it(`${role}: reset waits for every earlier accepted import PUT, including reverse server completion`, async () => {
      actor.role = role;
      const first = sync.importThemePackToPanel(theme(20, "#111111"));
      const second = sync.importThemePackToPanel(theme(30, "#222222"));
      const reset = sync.resetThemeOnPanel();
      await finishPutsNewestAdmittedFirst(2);
      await Promise.all([first, second, reset]);
      expect(requests).toHaveLength(2);
      expect(server).toEqual(resetValue(role));
      expect(commits.at(-1)).toEqual({ operation: "RESET", role });
      expectOnlyActorEndpoints(role);
    });
    it(`${role}: still cancels an unstarted debounce timer on reset`, async () => {
      actor.role = role;
      sync.scheduleThemePackPersist();
      await sync.resetThemeOnPanel();
      await vi.advanceTimersByTimeAsync(1000);
      expect(requests).toHaveLength(0);
      expect(server).toEqual(resetValue(role));
      expectOnlyActorEndpoints(role);
    });
    it(`${role}: a failed earlier PUT does not poison reset and keeps existing error delivery`, async () => {
      actor.role = role;
      sync.scheduleThemePackPersist(); await vi.advanceTimersByTimeAsync(500);
      expect(requests).toHaveLength(1);
      const reset = sync.resetThemeOnPanel();
      const failure = new Error("synthetic PUT rejection");
      requests[0].fail(failure);
      await reset; await drain();
      expect(errors).toHaveBeenCalledExactlyOnceWith(failure);
      expect(server).toEqual(resetValue(role));
      expectOnlyActorEndpoints(role);
    });
    it(`${role}: ordinary import still persists its captured appearance`, async () => {
      actor.role = role;
      const imported = sync.importThemePackToPanel(theme(42, "#abcdef"));
      await drain(); expect(requests).toHaveLength(1);
      requests[0].succeed(); await imported;
      expect(server.light.accent).toBe(theme(42, "#abcdef").light.accent);
      expect(server.light.accent).toBe("#abcdef");
      expect(commits).toEqual([{ operation: "PUT", role }]);
      expectOnlyActorEndpoints(role);
    });
    it(`${role}: reset rejection still reaches its caller without applying success`, async () => {
      actor.role = role;
      const before = structuredClone(server);
      const failure = new Error("synthetic RESET rejection");
      api[role].reset.mockRejectedValue(failure);
      await expect(sync.resetThemeOnPanel()).rejects.toBe(failure);
      expect(server).toEqual(before);
      expect(errors).not.toHaveBeenCalled();
      expectOnlyActorEndpoints(role);
    });
  }
});
