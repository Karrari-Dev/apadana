import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { ProtocolListResponse, ProtocolSettingsRead, PskRotationProgress } from "@/types/api";

const io = vi.hoisted(() => ({ apply: vi.fn(), read: vi.fn(), success: vi.fn(), info: vi.fn(), error: vi.fn(), invalidate: vi.fn(), cache: vi.fn(), translate: (key: string) => key }));
const state = vi.hoisted(() => ({ protocol: {} as ProtocolSettingsRead, progress: undefined as PskRotationProgress | undefined }));
vi.mock("@tanstack/react-query", () => ({
  useQueryClient: () => ({ setQueryData: io.cache, invalidateQueries: io.invalidate }),
  useQuery: ({ queryKey }: { queryKey: unknown[] }) => ({
    data: queryKey.length === 1 && queryKey[0] === "nodes" ? []
      : queryKey[1] === "l2tp-psk-rotation" ? state.progress
      : queryKey[0] === "settings" || queryKey[0] === "nodes" ? { protocols: [state.protocol] } : undefined,
    isLoading: false, isError: false,
  }),
}));
vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: { updateProtocolQuick: io.apply, protocol: io.read, pskRotation: vi.fn() },
  nodesApi: { updateProtocolQuick: io.apply, protocolSettings: io.read }, systemApi: {},
}));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ permissions: ["*"] }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: io.translate }) }));
vi.mock("@/lib/permissions", () => ({ canSaveRawProtocolConfig: () => true, canRestartServices: () => true, canReadNodes: () => false }));
vi.mock("sonner", () => ({ toast: { success: io.success, info: io.info, error: io.error, warning: vi.fn() } }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div", CardDescription: "p", CardHeader: "header", CardTitle: "h2" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "input" }));
vi.mock("@/components/ui/textarea", () => ({ Textarea: "textarea" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select" }));
import { SettingsProtocolsPanel } from "./settings-protocols-panel";

let view: ReactTestRenderer | undefined;
const rotation = (sequence = 1): PskRotationProgress => ({ id: String(sequence).repeat(32), sequence,
  origin_node_id: 1, status: "pending", total: 2, applied: 0, pending: 2, failed: 0, superseded: 0,
  hosts: [{ node_id: 1, name: "synthetic-panel", status: "pending" }, { node_id: 8, name: "synthetic-node", status: "pending" }],
} as PskRotationProgress);
const flush = async () => { await act(async () => { for (let i = 0; i < 5; i++) await Promise.resolve(); }); };
const render = async (nodeId?: number) => { await act(async () => {
  const element = createElement(SettingsProtocolsPanel, { nodeId });
  if (view) view.update(element); else view = create(element);
}); };
async function click(label: string) {
  const button = view!.root.findAllByType("button").find((item) => item.children.includes(label)
    || item.findAll((child) => child.type === "span" && child.children.includes(label)).length > 0)!;
  await act(async () => { button.props.onClick(); });
}
async function submit() {
  await act(async () => view!.root.findByProps({ id: "l2tp-ipsec-psk" }).props.onChange({ target: { value: "synthetic-new" } }));
  io.apply.mockResolvedValueOnce({ protocol: "l2tp", restarted: false, service_status: "active", settings: state.protocol,
    psk_rotation: rotation(), message: "accepted", failed_hosts: [] });
  await click("settingsProtocols.pskApply");
}
async function targetApplied() {
  state.progress = { ...rotation(), applied: 1, pending: 1, hosts: rotation().hosts.map((row) => row.node_id === 1 ? { ...row, status: "applied" } : row) };
  await render(); await flush();
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); vi.resetAllMocks(); state.progress = undefined;
  state.protocol = { protocol: "l2tp", label: "L2TP", installed: true, service_status: "active", config_path: "/fixture/l2tp", config_content: "unchanged config", ports_readonly: [],
    port: null, port_udp: null, transport: null, secondary_config_path: null, secondary_config_content: null,
    can_edit_port: false, can_edit_transport: false, can_edit_ipsec_psk: true, ipsec_psk_configured: true, ipsec_psk: "synthetic-old" };
  io.invalidate.mockResolvedValue(undefined);
  io.cache.mockImplementation((_key: unknown, update: (old: ProtocolListResponse) => ProtocolListResponse) => { state.protocol = update({ protocols: [state.protocol] }).protocols[0]; });
  io.read.mockResolvedValue({ ...state.protocol, ipsec_psk: "synthetic-new" });
});
afterEach(async () => { if (view) await act(async () => view!.unmount()); view = undefined; vi.unstubAllGlobals(); });

it("refreshes the applied origin key once while other targets remain pending and preserves a config draft", async () => {
  await render(); await submit();
  await click("settingsProtocols.showConfig");
  await act(async () => view!.root.findByType("textarea").props.onChange({ target: { value: "unsaved draft" } }));
  await targetApplied(); await render();
  expect(io.read).toHaveBeenCalledExactlyOnceWith("l2tp");
  expect(view!.root.findByProps({ id: "l2tp-ipsec-psk-current" }).props.value).toBe("synthetic-new");
  expect(view!.root.findByType("textarea").props.value).toBe("unsaved draft");
  await targetApplied(); expect(io.read).toHaveBeenCalledOnce();
});
it("does not let an old readback patch a different target after navigation", async () => {
  let finish!: (value: ProtocolSettingsRead) => void;
  io.read.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
  await render(); await submit(); await targetApplied();
  const calls = io.cache.mock.calls.length;
  await render(8);
  await act(async () => { finish({ ...state.protocol, ipsec_psk: "synthetic-new" }); });
  expect(io.cache).toHaveBeenCalledTimes(calls);
});
