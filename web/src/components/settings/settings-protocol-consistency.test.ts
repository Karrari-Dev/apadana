import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { ProtocolSettingsRead } from "@/types/api";

const io = vi.hoisted(() => ({
  apply: vi.fn(), save: vi.fn(), host: vi.fn(), status: vi.fn(), success: vi.fn(), warning: vi.fn(), info: vi.fn(), error: vi.fn(),
  translate: vi.fn(), cache: vi.fn(), invalidate: vi.fn(),
}));
const state = vi.hoisted(() => ({ protocol: {} as ProtocolSettingsRead }));
vi.mock("@tanstack/react-query", () => ({
  useQueryClient: () => ({ setQueryData: io.cache, invalidateQueries: io.invalidate }),
  useQuery: ({ queryKey }: { queryKey: unknown[] }) => ({
    data: queryKey[0] === "settings" && queryKey[1] === "protocols"
      ? { protocols: [state.protocol] } : undefined,
    isLoading: false, isError: false,
  }),
}));
vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: { updateProtocolQuick: io.apply, saveProtocolConfig: io.save, protocol: io.status }, nodesApi: {}, systemApi: { hostStatus: io.host },
}));
vi.mock("@/components/providers/admin-session-provider", () => ({
  useAdminSession: () => ({ permissions: ["*"] }),
}));
vi.mock("@/lib/permissions", () => ({
  canSaveRawProtocolConfig: () => true, canRestartServices: () => true, canReadNodes: () => false,
}));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: io.translate }) }));
vi.mock("sonner", () => ({ toast: {
  success: io.success, warning: io.warning, info: io.info, error: io.error,
} }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({
  Card: "section", CardContent: "div", CardDescription: "p", CardHeader: "header", CardTitle: "h2",
}));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "input" }));
vi.mock("@/components/ui/textarea", () => ({ Textarea: "textarea" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select" }));
import { SettingsProtocolsPanel } from "./settings-protocols-panel";


let view: ReactTestRenderer;
beforeEach(() => {
  vi.resetAllMocks(); vi.useFakeTimers();
  vi.stubGlobal("window", { setTimeout });
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  io.translate.mockImplementation((key: string) => key);
  state.protocol = { protocol: "wireguard", label: "WireGuard", installed: true,
    service_status: "active", config_path: "/fixture/base.conf", config_content: "ListenPort = 51821",
    port: 51821, port_udp: null, transport: null, secondary_config_path: null, secondary_config_content: null, ports_readonly: [], can_edit_port: true, can_edit_transport: false,
    can_edit_ipsec_psk: false, ipsec_psk_configured: false } as ProtocolSettingsRead;
  io.cache.mockImplementation((_key, update) => {
    state.protocol = update({ protocols: [state.protocol] }).protocols[0];
  });
  io.host.mockResolvedValue({ services: [{ id: "wireguard", status: "active" }] });
  io.status.mockImplementation(async () => ({ ...state.protocol, service_status: "active", applied_port: state.protocol.port }));
});
afterEach(async () => {
  if (view) await act(async () => { view.unmount(); });
  vi.useRealTimers(); vi.unstubAllGlobals();
});
async function render() {
  await act(async () => {
    if (view && view.toJSON()) view.update(createElement(SettingsProtocolsPanel));
    else view = create(createElement(SettingsProtocolsPanel));
  });
}
async function click(label: string) {
  const button = view.root.findAllByType("button").find(n => n.children.includes(label) || n.findAll(child => child.type === "span" && child.children.includes(label)).length > 0)!;
  expect(button).toBeDefined();
  await act(async () => { await button.props.onClick(); });
}
async function showConfig() {
  await click("settingsProtocols.showConfig");
}
async function port(value: string) {
  await act(async () => { view.root.findByProps({ id: "wireguard-port" }).props.onChange({ target: { value } }); });
}
it("status-only refresh preserves an unsaved port draft", async () => {
  await render(); await port("51855");
  state.protocol = { ...state.protocol, service_status: "activating" };
  await render();
  expect(view.root.findByProps({ id: "wireguard-port" }).props.value).toBe("51855");
});
it("successful quick save updates port and raw editor from the same response", async () => {
  await render(); await port("51855");
  io.apply.mockResolvedValue({ settings: { ...state.protocol, port: 51855, config_content: "ListenPort = 51855" } });
  await click("settingsProtocols.applyPort"); await render();
  expect(view.root.findByProps({ id: "wireguard-port" }).props.value).toBe("51855");
  expect(view.root.findAllByType("textarea")).toHaveLength(0);
  await showConfig();
  expect(view.root.findByType("textarea").props.value).toBe("ListenPort = 51855");
});
it("late restart verification never restores a prior save over a newer quick save", async () => {
  await render();
  await showConfig();
  await act(async () => { view.root.findByType("textarea").props.onChange({ target: { value: "ListenPort = 51855" } }); });
  io.save.mockResolvedValue({ restarted: true, settings: { ...state.protocol, port: 51855, config_content: "ListenPort = 51855", service_status: "activating" } });
  await click("settingsProtocols.saveConfig"); await render();
  await port("51866");
  io.apply.mockResolvedValue({ settings: { ...state.protocol, port: 51866, config_content: "ListenPort = 51866", service_status: "active" } });
  await click("settingsProtocols.applyPort"); await render();
  const completedCalls = io.cache.mock.calls.length;
  await act(async () => { await vi.advanceTimersByTimeAsync(60000); });
  expect(state.protocol.port).toBe(51866);
  expect(state.protocol.config_content).toBe("ListenPort = 51866");
  expect(io.cache).toHaveBeenCalledTimes(completedCalls);
});

it("one lightweight watcher waits for the requested listener without an artificial three-second delay", async () => {
  await render(); await port("51855");
  io.status.mockResolvedValueOnce({ ...state.protocol, service_status: "active", applied_port: 51821 })
    .mockResolvedValue({ ...state.protocol, service_status: "active", applied_port: 51855 });
  io.apply.mockResolvedValue({ restarted: true, settings: { ...state.protocol, port: 51855,
    config_content: "ListenPort = 51855", service_status: "activating" } });
  await click("settingsProtocols.applyPort"); await render();
  expect(io.status).toHaveBeenCalledOnce();
  expect(state.protocol.service_status).toBe("activating");
  await act(async () => { await vi.advanceTimersByTimeAsync(250); });
  expect(io.status).toHaveBeenCalledTimes(2);
  expect(io.status).toHaveBeenLastCalledWith("wireguard", expect.objectContaining({ statusOnly: true }));
  expect(state.protocol.service_status).toBe("active");
  expect(io.host).not.toHaveBeenCalled();
});

it("stops an unconfirmed listener watcher at thirty seconds and never announces success", async () => {
  await render(); await port("51855");
  io.status.mockImplementation(async () => ({ ...state.protocol, service_status: "active", applied_port: 51821 }));
  io.apply.mockResolvedValue({ restarted: true, settings: { ...state.protocol, port: 51855,
    config_content: "ListenPort = 51855", service_status: "activating" } });
  await click("settingsProtocols.applyPort"); await render();
  await act(async () => { await vi.advanceTimersByTimeAsync(31_000); });
  const calls = io.status.mock.calls.length;
  expect(calls).toBeLessThanOrEqual(40);
  expect(io.warning).toHaveBeenCalledOnce();
  expect(io.success).not.toHaveBeenCalledWith("settingsProtocols.confirmRunning", expect.anything());
  await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
  expect(io.status).toHaveBeenCalledTimes(calls);
});
