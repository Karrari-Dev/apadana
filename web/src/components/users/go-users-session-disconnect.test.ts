import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminSession } from "@/types/api";
import { GoUserSessions } from "./go-users-page";

const mocks = vi.hoisted(() => ({ disconnect: vi.fn(), message: vi.fn(), error: vi.fn(), success: vi.fn() }));
vi.mock("@/lib/api/endpoints", () => ({ sessionsApi: { disconnect: mocks.disconnect } }));
vi.mock("sonner", () => ({ toast: { message: mocks.message, error: mocks.error, success: mocks.success } }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));

const session: AdminSession = {
  session_id: "wireguard:synthetic", username: "qa", user_id: 7, protocol: "wireguard",
  node_id: 3, node_name: "test-node", connected_at: "2030-01-01T00:00:00Z", last_seen: null,
  bytes_up: 1, bytes_down: 1, active: true, client_ip: null,
};

let view: ReactTestRenderer | undefined;
beforeEach(() => {
  vi.resetAllMocks();
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
});
afterEach(async () => { if (view) await act(async () => view!.unmount()); });

describe("Go Users detail session actions", () => {
  it("locks duplicate disconnects, keeps the row after acceptance, and only reports pending", async () => {
    let finish!: (value: object) => void;
    mocks.disconnect.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    const reload = vi.fn().mockResolvedValue(undefined);
    await act(async () => { view = create(createElement(GoUserSessions, { sessions: [session], loading: false, error: null, reload })); });
    const button = () => view!.root.findByType("button");
    await act(async () => { button().props.onClick(); button().props.onClick(); });
    expect(mocks.disconnect).toHaveBeenCalledExactlyOnceWith(session.session_id, { user_id: 7, protocol: "wireguard", node_id: 3 });
    expect(button().props.disabled).toBe(true);
    await act(async () => { finish({ accepted: false, pending: true }); });
    expect(reload).toHaveBeenCalledOnce();
    expect(mocks.message).toHaveBeenCalledWith("sessions.toasts.disconnectPending");
    expect(mocks.success).not.toHaveBeenCalled();
    expect(button().props.disabled).toBe(false);
  });

  it("reports a request failure and leaves the session available to retry", async () => {
    mocks.disconnect.mockRejectedValue(new Error("synthetic disconnect failure"));
    const reload = vi.fn().mockResolvedValue(undefined);
    await act(async () => { view = create(createElement(GoUserSessions, { sessions: [session], loading: false, error: null, reload })); });
    await act(async () => { view!.root.findByType("button").props.onClick(); });
    expect(mocks.error).toHaveBeenCalledWith("synthetic disconnect failure");
    expect(reload).not.toHaveBeenCalled();
    expect(view!.root.findByType("button").props.disabled).toBe(false);
  });
});
