import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PanelSettingsRead } from "@/types/api";

type Apply = { id: string; target_port: number; phase: string };
const state = vi.hoisted(() => ({ data: {} as PanelSettingsRead & { subscription_port_apply?: Apply } }));
const io = vi.hoisted(() => ({
  invalidateQueries: vi.fn(), updateSubscriptionSettings: vi.fn(), sync: vi.fn(),
  success: vi.fn(), error: vi.fn(), translate: vi.fn(),
}));
const queryClient = { invalidateQueries: io.invalidateQueries };
vi.mock("@tanstack/react-query", () => ({ useQueryClient: () => queryClient }));
vi.mock("@/hooks/use-panel-settings", () => ({ usePanelSettings: () => ({ data: state.data, isLoading: false }) }));
vi.mock("@/lib/api/endpoints", () => ({ settingsApi: { updateSubscriptionSettings: io.updateSubscriptionSettings } }));
vi.mock("@/lib/subscription-path", () => ({ syncSubscriptionSettingsCache: io.sync }));
vi.mock("@/lib/static-ui", () => ({ isStaticUi: () => false }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ permissions: ["*"] }) }));
vi.mock("@/lib/permissions", () => ({ canWriteSettings: () => true }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: io.translate }) }));
vi.mock("sonner", () => ({ toast: { success: io.success, error: io.error } }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({
  Card: "section", CardContent: "div", CardDescription: "p", CardHeader: "header", CardTitle: "h2",
}));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
import { SettingsSubscriptionPanel } from "./settings-subscription-panel";

let view: ReactTestRenderer | undefined;
const apply = (phase: string): Apply => ({ id: "1234567890abcdef1234567890abcdef", target_port: 5778, phase });
const render = () => createElement(SettingsSubscriptionPanel, { panelPort: 5667 });
async function mount() { await act(async () => { view = create(render()); }); }
async function phase(value: string) {
  state.data = { ...state.data, subscription_port_apply: apply(value) };
  await act(async () => { view!.update(render()); });
}
beforeEach(() => {
  vi.useFakeTimers();
  vi.resetAllMocks();
  io.translate.mockImplementation((key: string) => key);
  io.invalidateQueries.mockResolvedValue(undefined);
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  state.data = {
    path_prefix: "admin", panel_url_path: "/admin", server_address: "192.0.2.1", ui_port: 5667,
    subscription_ui_port: 5778, subscription_path_prefix: "portal", subscription_url_path: "/portal",
    subscription_server_address: "192.0.2.1", display_calendar: "jalali", display_timezone: "asia_tehran",
    subscription_link_example: "http://192.0.2.1:5668/portal/<token>",
    subscription_port_apply: apply("pending"),
  };
  io.updateSubscriptionSettings.mockImplementation(async () => {
    state.data = { ...state.data, subscription_port_apply: { ...apply("pending"), id: "abcdef1234567890abcdef1234567890" } };
    return state.data;
  });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  vi.useRealTimers();
});

describe("subscription port final result", () => {
  it("polls a saved pending operation and stops polling on unmount", async () => {
    await mount();
    await act(async () => { await vi.advanceTimersByTimeAsync(1600); });
    expect(io.invalidateQueries).toHaveBeenCalledWith({ queryKey: ["settings", "panel"] });
    const count = io.invalidateQueries.mock.calls.length;
    await act(async () => { view!.unmount(); });
    view = undefined;
    await act(async () => { await vi.advanceTimersByTimeAsync(4000); });
    expect(io.invalidateQueries).toHaveBeenCalledTimes(count);
  });
  it("announces success once after the exact pending operation becomes applied", async () => {
    await mount();
    expect(io.success).not.toHaveBeenCalled();
    await phase("applied");
    expect(io.success).toHaveBeenCalledExactlyOnceWith("settingsSubscription.toasts.savedPortListening");
    await act(async () => { view!.update(render()); });
    expect(io.success).toHaveBeenCalledTimes(1);
  });
  it("exposes a child failure and permits retry without changing a saved value", async () => {
    await mount();
    await phase("failed");
    expect(io.error).toHaveBeenCalledWith("settingsSubscription.portApplyFailed");
    io.invalidateQueries.mockClear();
    await act(async () => { await vi.advanceTimersByTimeAsync(5100); });
    expect(io.invalidateQueries).toHaveBeenCalledWith({ queryKey: ["settings", "panel"] });
    const save = view!.root.findAll((node) => node.type === "button").at(-1)!;
    expect(save.props.disabled).toBe(false);
    await act(async () => { await view!.root.findByType("form").props.onSubmit({ preventDefault() {}, persist() {} }); });
    expect(io.updateSubscriptionSettings).toHaveBeenCalledWith({ subscription_ui_port: 5778 }, expect.any(Number));
    expect(io.success).not.toHaveBeenCalledWith("settingsSubscription.toasts.savedPortListening");
    expect(io.success).toHaveBeenCalledWith("settingsSubscription.toasts.savedPortApplying");
  });
  it("does not poll or replay an old completion just because the page is opened", async () => {
    state.data = { ...state.data, subscription_port_apply: apply("applied") };
    await mount();
    await act(async () => { await vi.advanceTimersByTimeAsync(4000); });
    expect(io.invalidateQueries).not.toHaveBeenCalled();
    expect(io.success).not.toHaveBeenCalled();
  });
});


it("retains unsaved form input while only the saved operation phase changes", async () => {
  await mount();
  const input = view!.root.findByProps({ id: "subscription-server-address" });
  await act(async () => {
    await input.props.onChange({ target: { name: input.props.name, value: "new.example.test" } });
  });
  expect(view!.root.findAll((node) => node.type === "button").at(-1)!.props.disabled).toBe(false);
  await phase("applying");
  expect(view!.root.findAll((node) => node.type === "button").at(-1)!.props.disabled).toBe(false);
  await act(async () => { await view!.root.findByType("form").props.onSubmit({ preventDefault() {}, persist() {} }); });
  expect(io.updateSubscriptionSettings).toHaveBeenCalledWith(
    { subscription_server_address: "new.example.test" }, expect.any(Number),
  );
});


it("reconciles saved settings after losing the port-change reply", async () => {
  state.data = { ...state.data, subscription_ui_port: 5668, subscription_port_apply: undefined };
  io.updateSubscriptionSettings.mockRejectedValueOnce(new Error("injected lost reply"));
  await mount();
  const input = view!.root.findByProps({ id: "subscription-port" });
  await act(async () => { await input.props.onChange({ target: { name: input.props.name, value: "5778" } }); });
  expect(view!.root.findAll((node) => node.type === "button").at(-1)!.props.disabled).toBe(false);
  await act(async () => { await view!.root.findByType("form").props.onSubmit({ preventDefault() {}, persist() {} }); });
  expect(io.updateSubscriptionSettings).toHaveBeenCalledWith({ subscription_ui_port: 5778 }, expect.any(Number));
  expect(io.invalidateQueries).toHaveBeenCalledWith({ queryKey: ["settings", "panel"] });
  state.data = { ...state.data, subscription_ui_port: 5778, subscription_port_apply: apply("applied"),
    subscription_link_example: "http://192.0.2.1:5778/portal/<token>" };
  await act(async () => { view!.update(render()); });
  expect(view!.root.findAll((node) => node.type === "button").at(-1)!.props.disabled).toBe(true);
  const results = view!.root.findAll((node) => node.props.role === "status");
  expect(results.some((node) => node.children.includes("settingsSubscription.portApplySucceeded"))).toBe(true);
});
