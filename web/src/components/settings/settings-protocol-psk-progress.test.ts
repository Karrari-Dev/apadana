import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { ProtocolSettingsRead } from "@/types/api";

const io = vi.hoisted(() => ({
  apply: vi.fn(), read: vi.fn(), success: vi.fn(), warning: vi.fn(), info: vi.fn(), error: vi.fn(),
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
  settingsApi: { updateProtocolQuick: io.apply, protocol: io.read }, nodesApi: {}, systemApi: {},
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

let view: ReactTestRenderer | undefined;
const operation = (status: string) => ({
  id: "1234567890abcdef1234567890abcdef", status, total: 3,
  applied: status === "applied" ? 3 : 1, pending: status === "applied" ? 0 : 2,
  failed: 0, superseded: 0, hosts: [],
});
beforeEach(() => {
  vi.resetAllMocks();
  io.translate.mockImplementation((key: string) => key);
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean })
    .IS_REACT_ACT_ENVIRONMENT = true;
  state.protocol = {
    protocol: "l2tp", label: "L2TP", installed: true, service_status: "active",
    config_path: "/fixture/l2tp.conf", config_content: "fixture configuration",
    ports_readonly: ["500", "4500", "1701"], can_edit_port: false,
    can_edit_transport: false, ipsec_psk_configured: true, can_edit_ipsec_psk: true,
    ipsec_psk: "old-synthetic-value",
  } as ProtocolSettingsRead;
  io.read.mockResolvedValue({ ...state.protocol, ipsec_psk: "new-synthetic-value" });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
});
async function apply(progress?: ReturnType<typeof operation>) {
  io.apply.mockResolvedValue({
    protocol: "l2tp", restarted: false, service_status: "active", settings: state.protocol,
    message: "accepted", failed_hosts: [], ...(progress ? { psk_rotation: progress } : {}),
  });
  await act(async () => { view = create(createElement(SettingsProtocolsPanel)); });
  const input = view!.root.findByProps({ id: "l2tp-ipsec-psk" });
  await act(async () => { input.props.onChange({ target: { value: "new-synthetic-value" } }); });
  const button = view!.root.findAllByType("button").find(
    (node) => node.children.includes("settingsProtocols.pskApply"),
  )!;
  expect(button.props.disabled).toBe(false);
  await act(async () => { button.props.onClick(); await Promise.resolve(); });
  expect(io.apply).toHaveBeenCalledOnce();
}
it("does not announce all-host PSK success when durable work is only pending", async () => {
  await apply(operation("pending"));
  expect(io.success).not.toHaveBeenCalledWith("settingsProtocols.pskUpdated");
  expect(io.info).toHaveBeenCalledWith("settingsProtocols.pskPending");
  expect(view!.root.findAll((node) => node.props.role === "status").length).toBeGreaterThan(0);
});
it("preserves a legacy response without durable progress metadata", async () => {
  await apply();
  expect(io.success).toHaveBeenCalledWith("settingsProtocols.pskUpdated");
  expect(io.error).not.toHaveBeenCalled();
});
it("announces completed host file propagation only for the applied operation", async () => {
  await apply(operation("applied"));
  expect(io.success).toHaveBeenCalledWith("settingsProtocols.pskUpdated");
  expect(io.info).not.toHaveBeenCalledWith("settingsProtocols.pskPending");
});

it("identifies a missing replacement key only when Apply is attempted", async () => {
  await act(async () => { view = create(createElement(SettingsProtocolsPanel)); });
  expect(view!.root.findAllByProps({ id: "l2tp-ipsec-psk-error" })).toHaveLength(0);
  const button = view!.root.findAllByType("button").find((node) => node.children.includes("settingsProtocols.pskApply"))!;
  await act(async () => { button.props.onClick(); });
  expect(view!.root.findByProps({ id: "l2tp-ipsec-psk-error" }).props.children).toBe("settingsProtocols.pskRequired");
  expect(io.apply).not.toHaveBeenCalled();
});
