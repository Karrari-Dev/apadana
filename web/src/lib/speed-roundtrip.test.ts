
import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { UseFormReturn } from "react-hook-form";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Node, ResellerListItem, User } from "@/types/api";
import type { UserFormValues } from "@/components/users/user-form-dialog";
import { formValuesToUserPayload } from "@/lib/user-form-payload";
import { formatSpeedLimit, kbpsToSpeed, speedToApiPayload, MAX_SPEED_LIMIT_KBPS } from "./speed-units";

const api = vi.hoisted(() => ({
  list: vi.fn(), httpsStatus: vi.fn(), update: vi.fn(), create: vi.fn(),
  nodes: vi.fn(), assigned: vi.fn(),
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
const actor = vi.hoisted(() => ({
  cap: null as number | null, protocols: ["openvpn"], t: (key: string) => key,
}));
const harness = vi.hoisted(() => ({
  form: undefined as UseFormReturn<UserFormValues> | undefined,
  resellerSubmit: undefined as (() => Promise<unknown>) | undefined,
}));
vi.mock("react-hook-form", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react-hook-form")>();
  return {
    ...actual,
    useForm: (options: Parameters<typeof actual.useForm>[0]) => {
      const form = actual.useForm(options);
      harness.form = form as unknown as UseFormReturn<UserFormValues>;
      return form;
    },
  };
});
vi.mock("@tanstack/react-query", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@tanstack/react-query")>();
  return {
    ...actual,
    useMutation: (options: Parameters<typeof actual.useMutation>[0]) => {
      const mutation = actual.useMutation(options);
      if (options.mutationFn?.length === 0) {
        harness.resellerSubmit = () => mutation.mutateAsync(undefined);
      }
      return mutation;
    },
  };
});
vi.mock("@/lib/api/endpoints", () => ({
  resellersApi: api, nodesApi: { list: api.nodes }, usersApi: { listNodes: api.assigned },
}));
vi.mock("@/hooks/use-reseller-scope", () => ({
  useResellerScope: () => ({
    isReseller: true, allowedProtocols: actor.protocols, scopeReady: true,
    me: { speed_limit_kbps: actor.cap, cap_allocation: false },
  }),
}));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: actor.t }) }));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/switch", () => ({ Switch: "switch" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "checkbox" }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/unit-segment", () => ({ QuantityWithUnit: "div", UnitSegment: "select" }));
vi.mock("@/components/ui/display-time-preview", () => ({ DisplayTimePreview: "span" }));
vi.mock("@/components/users/shop-catalog-status", () => ({ ShopCatalogStatus: () => null }));
vi.mock("@/components/users/protocol-badge", () => ({ ProtocolBadge: "span" }));
vi.mock("@/components/users/bulk-progress-banner", () => ({ BulkProgressBanner: "div" }));
vi.mock("@/components/enterprise/empty-state", () => ({ EmptyState: "div" }));
vi.mock("@/components/enterprise/page-header", () => ({
  PageHeader: ({ actions }: { actions: ReactNode }) => createElement("header", null, actions),
}));
vi.mock("@/components/layout/shell-heading", () => ({ ShellHeading: ({ children }: { children?: ReactNode }) => children ?? null }));
vi.mock("@/components/ui/dropdown-menu", () => ({
  DropdownMenu: ({ children }: { children: ReactNode }) => children,
  DropdownMenuContent: "div", DropdownMenuItem: "button", DropdownMenuTrigger: ({ children }: { children: ReactNode }) => children,
}));
vi.mock("@/components/ui/dialog", async () => ({
  DialogPortalContainerContext: (await import("react")).createContext<HTMLElement | null>(null),
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
vi.mock("@/components/ui/alert-dialog", () => ({
  AlertDialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  AlertDialogAction: "button", AlertDialogCancel: "button", AlertDialogContent: "dialog",
  AlertDialogDescription: "p", AlertDialogFooter: "footer", AlertDialogHeader: "header", AlertDialogTitle: "h2",
}));
import { UserFormDialog } from "@/components/users/user-form-dialog";
import { ResellersPageContent } from "@/components/resellers/resellers-page-content";

let view: ReactTestRenderer | undefined;
let client: QueryClient | undefined;
const node: Node = {
  id: 1, name: "private-node", region: "fixture", public_endpoint: "192.0.2.1",
  agent_endpoint: "http://192.0.2.1:8090", status: "online", hmac_key_id: "fixture",
  last_heartbeat_at: null, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
};
const user: User = {
  id: 1, username: "private-user", note: "original note", tags: [],
  openvpn_enabled: true, wireguard_enabled: false, anyconnect_enabled: false, l2tp_ipsec_enabled: false,
  data_limit_bytes: null, data_limit_mb: null, speed_limit_kbps: null, max_connections: 1,
  connection_limit_mode: "strict", start_date: null, expiry_date: null, disabled_until: null,
  grace_until: null, is_active: true, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
  usage_rx_bytes: 0, usage_tx_bytes: 0, usage_bytes: 0, expiry_on_first_connect: false, expiry_duration_days: null,
};
const reseller: ResellerListItem = {
  id: 1, admin_id: 7, username: "private-shop", is_active: true, max_users: 20,
  traffic_pool_bytes: null, cap_allocation: false, expires_at: null, expired: false,
  speed_limit_kbps: null, allowed_protocols: ["openvpn"], allowed_node_ids: [],
  note: "original note", last_login_at: null, created_at: "2025-01-01T00:00:00Z",
  panel_domain: "", panel_path_prefix: "", panel_port: 20443, sub_domain: "", sub_path_prefix: "", sub_port: 20444,
  stats: { user_count: 0, active_user_count: 0, usage_bytes: 0, allocated_bytes: 0, pool_exceeded: false, unlimited_user_count: 0 },
};
const originals = [null, 999, 1000, 1001, 1004, 1006, 1009, 2000, 99_999_999, MAX_SPEED_LIMIT_KBPS];

function nativeInput(id: string): ReactTestInstance {
  const inputs = view!.root.findAll((item) => item.type === "input" && item.props.id === id);
  expect(inputs).toHaveLength(1);
  return inputs[0];
}
function assertDecimalInput(id: string) {
  const input = nativeInput(id);
  expect(input.props.inputMode).toBe("decimal");
  expect(input.props.type ?? "text").toBe("text");
  expect(input.props.step).toBeUndefined();
}
async function mount(element: ReactNode, configure?: (query: QueryClient) => void) {
  const activeClient = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  client = activeClient;
  configure?.(activeClient);
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client: activeClient }, element));
  });
  await act(async () => { await Promise.resolve(); });
}
async function openUser(original: number | null) {
  actor.cap = original;
  const submit = vi.fn<(values: UserFormValues) => Promise<undefined>>(async () => undefined);
  await mount(createElement(UserFormDialog, {
    open: true, onOpenChange: vi.fn(), mode: "edit", user: { ...user, speed_limit_kbps: original },
    onSubmit: submit,
  }), (query) => query.setQueryData(["user-form-nodes", 1, "default"], [node]));
  expect(harness.form!.getValues("node_ids")).toEqual([1]);
  return submit;
}
async function submitUser() {
  const button = view!.root.findAll((item) => item.type === "button" && item.props.type === "submit");
  expect(button).toHaveLength(1);
  expect(button[0].props.disabled).not.toBe(true);
  await act(async () => {
    await view!.root.findByType("form").props.onSubmit({ preventDefault() {}, persist() {} });
  });
}
async function openReseller(original: number | null) {
  const stored = { ...reseller, speed_limit_kbps: original };
  api.list.mockResolvedValue([stored]);
  api.update.mockImplementation(async (_id, patch) => ({ ...stored, ...patch }));
  await mount(createElement(ResellersPageContent), (query) => {
    query.setQueryData(["resellers"], [stored]);
    query.setQueryData(["resellers", "https-status"], { panel_https_locked: false });
  });
  await act(async () => { await editMenuItem().props.onSelect(); });
}
async function resellerInput(id: string, value: string) {
  const fields = view!.root.findAll((item) =>
    (item.type === "input" || item.type === "textarea") && item.props.id === id
  );
  expect(fields).toHaveLength(1);
  await act(async () => { fields[0].props.onChange({ target: { value } }); });
}
async function submitReseller() {
  await act(async () => { await harness.resellerSubmit!().catch(() => undefined); });
}

function editMenuItem() {
  const items = view!.root.findAll((node) => typeof node.props.onSelect === "function" && ([] as unknown[]).concat(node.props.children).includes("resellers.edit"));
  expect(items).toHaveLength(1);
  return items[0];
}

beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.stubGlobal("window", { location: { hostname: "panel.invalid", port: "" }, localStorage: { getItem: () => null, setItem: () => undefined, removeItem: () => undefined } });
  vi.clearAllMocks();
  harness.form = undefined;
  harness.resellerSubmit = undefined;
  actor.cap = null;
  api.nodes.mockResolvedValue([node]);
  api.assigned.mockResolvedValue([node]);
  api.httpsStatus.mockResolvedValue({ panel_https_locked: false });
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  vi.unstubAllGlobals();
  client?.clear();
  client = undefined;
});

describe("C03-F01 unchanged editable speed fidelity", () => {
  it.each(originals)("user note-only edit preserves %s Kbps within the same cap", async (original) => {
    const submitted = await openUser(original);
    assertDecimalInput("speed_limit_value");
    const defaults = harness.form!.getValues();
    await act(async () => { harness.form!.setValue("note", "note-only edit"); });
    await submitUser();
    expect(submitted).toHaveBeenCalledOnce();
    const payload = formValuesToUserPayload(submitted.mock.calls[0][0], "edit", null);
    expect(payload.speed_limit_kbps).toBe(original);
    expect(payload.note).toBe("note-only edit");
    expect(speedToApiPayload(defaults.speed_limit_value, defaults.speed_limit_unit).speed_limit_kbps).toBe(original);
  });
  it.each(originals)("reseller note-only edit preserves %s Kbps", async (original) => {
    await openReseller(original);
    assertDecimalInput("resellerSpeedLimit");
    await resellerInput("resellerNote", "note-only edit");
    await submitReseller();
    expect(api.update).toHaveBeenCalledOnce();
    const patch = JSON.parse(JSON.stringify(api.update.mock.calls[0][1]));
    expect(patch.speed_limit_kbps).toBe(original);
    expect(patch.clear_speed_limit).toBe(original == null);
    expect(patch.note).toBe("note-only edit");
  });
  it("accepts an explicitly entered exact three-decimal Mbps value through full user refinement", async () => {
    const submitted = await openUser(1006);
    assertDecimalInput("speed_limit_value");
    await act(async () => { harness.form!.setValue("speed_limit_value", 1.006); });
    await submitUser();
    expect(submitted).toHaveBeenCalledOnce();
    expect(formValuesToUserPayload(submitted.mock.calls[0][0], "edit").speed_limit_kbps).toBe(1006);
  });
  it("accepts an explicitly typed three-decimal Mbps reseller cap", async () => {
    await openReseller(1006);
    assertDecimalInput("resellerSpeedLimit");
    await resellerInput("resellerSpeedLimit", "1.006");
    await submitReseller();
    expect(api.update).toHaveBeenCalledOnce();
    expect(api.update.mock.calls[0][1].speed_limit_kbps).toBe(1006);
  });
  it("still rejects an explicitly entered user speed above the reseller cap", async () => {
    const submitted = await openUser(1006);
    await act(async () => { harness.form!.setValue("speed_limit_value", 1.007); });
    await submitUser();
    expect(submitted).not.toHaveBeenCalled();
    expect(harness.form!.formState.errors.speed_limit_value?.message).toBe("users.form.validation.speedExceedsCap");
  });
  it("retains the existing API speed ceiling refinement", async () => {
    const submitted = await openUser(null);
    await act(async () => { harness.form!.setValue("speed_limit_value", 100_000.001); });
    await submitUser();
    expect(submitted).not.toHaveBeenCalled();
    expect(harness.form!.formState.errors.speed_limit_value?.message).toBe("users.form.validation.speedExceedsMax");
  });
  it("retains ordinary display, unlimited, fractional-input and unsupported-storage conversion policies", () => {
    for (const [kbps, text] of [[null, "∞"], [999, "999 Kbps"], [1000, "1 Mbps"], [1001, "1 Mbps"], [1006, "1.01 Mbps"], [2000, "2 Mbps"]] as const) {
      expect(formatSpeedLimit(kbps)).toBe(text);
    }
    expect(speedToApiPayload(null, "mbps").speed_limit_kbps).toBeNull();
    expect(speedToApiPayload(0, "kbps").speed_limit_kbps).toBeNull();
    expect(speedToApiPayload(Number.NaN, "kbps").speed_limit_kbps).toBeNull();
    expect(speedToApiPayload(1.2345, "mbps").speed_limit_kbps).toBe(1235);
    expect(speedToApiPayload(12.6, "kbps").speed_limit_kbps).toBe(13);
    expect(kbpsToSpeed(1006.5)).toEqual({ value: 1.01, unit: "mbps" });
    expect(kbpsToSpeed(100_000_001)).toEqual({ value: 100_000, unit: "mbps" });
    expect(kbpsToSpeed(10_000_000_000_000_000)).toEqual({ value: 10_000_000_000_000, unit: "mbps" });
  });
});
