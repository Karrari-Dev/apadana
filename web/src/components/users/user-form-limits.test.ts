import { createElement, type ComponentProps, type ReactNode } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { UseFormReturn } from "react-hook-form";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Node, User } from "@/types/api";
import { t as translate } from "@/lib/i18n";
import { formValuesToUserPayload } from "@/lib/user-form-payload";

const api = vi.hoisted(() => ({ listNodes: vi.fn(), assignedNodes: vi.fn() }));
const harness = vi.hoisted(() => ({ form: undefined as UseFormReturn<UserFormValues> | undefined, reseller: false }));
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
vi.mock("@/lib/api/endpoints", () => ({
  nodesApi: { list: api.listNodes }, usersApi: { listNodes: api.assignedNodes },
}));
vi.mock("@/hooks/use-reseller-scope", () => ({
  useResellerScope: () => ({ isReseller: harness.reseller, allowedProtocols: null, scopeReady: true, me: null }),
}));
vi.mock("@/components/providers/i18n-provider", () => ({
  useI18n: () => ({ t: (key: string, vars?: Record<string, string | number>) => translate("en", key, vars) }),
}));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "checkbox" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/unit-segment", () => ({ QuantityWithUnit: "div", UnitSegment: "select" }));
vi.mock("@/components/ui/display-time-preview", () => ({ DisplayTimePreview: "span" }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
import { UserFormDialog, type UserFormValues } from "./user-form-dialog";

const node: Node = {
  id: 1, name: "fixture-node", region: "fixture", public_endpoint: "192.0.2.1",
  agent_endpoint: "http://192.0.2.1:8090", status: "online", hmac_key_id: "fixture",
  last_heartbeat_at: null, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
};
const stored: User = {
  id: 123, username: "123", note: "", tags: [],
  openvpn_enabled: true, wireguard_enabled: true, anyconnect_enabled: false, l2tp_ipsec_enabled: false,
  data_limit_bytes: 120_000_000, data_limit_mb: null, speed_limit_kbps: 2000, max_connections: 3,
  connection_limit_mode: "strict", start_date: null, expiry_date: null, disabled_until: null,
  grace_until: null, is_active: true, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
  usage_rx_bytes: 0, usage_tx_bytes: 0, usage_bytes: 0, expiry_on_first_connect: false, expiry_duration_days: 28,
  expiry_type: "duration_days", expiry_days: 28,
};

let view: ReactTestRenderer | undefined;
let client: QueryClient | undefined;

function field(id: string): ReactTestInstance {
  const inputs = view!.root.findAll((item) => item.type === "input" && item.props.id === id);
  expect(inputs).toHaveLength(1);
  return inputs[0];
}
type SubmitHandler = NonNullable<ComponentProps<typeof UserFormDialog>["onSubmit"]>;

async function mount(props: Partial<ComponentProps<typeof UserFormDialog>> = {}) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client = queryClient;
  queryClient.setQueryData(["user-form-nodes", props.mode === "create" ? "create" : stored.id, "default"], [node]);
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client: queryClient }, createElement(UserFormDialog, {
      open: true,
      mode: "edit",
      user: stored,
      onOpenChange: vi.fn(),
      onSubmit: vi.fn(),
      goCapabilities: { managedPolicies: true },
      ...props,
    })));
  });
  for (let n = 0; n < 5; n += 1) {
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
  }
}
async function submit() {
  await act(async () => {
    await view!.root.findByType("form").props.onSubmit({ preventDefault() {}, persist() {} });
  });
}

beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.clearAllMocks();
  harness.form = undefined;
  harness.reseller = false;
  api.listNodes.mockResolvedValue([node]);
  api.assignedNodes.mockResolvedValue([node]);
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  client?.clear();
});

describe("edit keeps the stored connection limits", () => {
  it("shows volume, speed, and the connection cap from the account", async () => {
    await mount();
    expect(harness.form!.getValues()).toMatchObject({
      data_limit_value: 120, data_limit_unit: "mb",
      speed_limit_value: 2, speed_limit_unit: "mbps",
      max_connections: 3,
    });
    expect(field("data_limit_value").props.value).toBe("120");
    expect(field("speed_limit_value").props.value).toBe("2");
    expect(field("max_connections").props.value).toBe("3");
  });

  it("saves a speed change without clearing volume or the connection cap", async () => {
    const onSubmit = vi.fn<SubmitHandler>(async () => undefined);
    await mount({ onSubmit });
    await act(async () => { harness.form!.setValue("speed_limit_value", 4, { shouldDirty: true }); });
    await submit();
    expect(onSubmit).toHaveBeenCalledOnce();
    const payload = formValuesToUserPayload(onSubmit.mock.calls[0][0], "edit", stored.data_limit_bytes);
    expect(payload.speed_limit_kbps).toBe(4000);
    expect(payload.data_limit_bytes).toBe(120_000_000);
    expect(payload.max_connections).toBe(3);
  });

  it("rejects a positive speed below rounding precision but preserves intentional zero", async () => {
    const onSubmit = vi.fn<SubmitHandler>(async () => undefined);
    await mount({ onSubmit });
    await act(async () => { harness.form!.setValue("speed_limit_value", 0.0004, { shouldDirty: true }); });
    await submit();
    expect(onSubmit).not.toHaveBeenCalled();
    await act(async () => { harness.form!.setValue("speed_limit_value", 0, { shouldDirty: true }); });
    await submit();
    expect(onSubmit).toHaveBeenCalledOnce();
    expect(formValuesToUserPayload(onSubmit.mock.calls[0][0], "edit").speed_limit_kbps).toBeNull();
  });
  it("keeps a connection count of 0 or 11 on the field and refuses the save", async () => {
    const onSubmit = vi.fn<SubmitHandler>(async () => undefined);
    await mount({ onSubmit });
    for (const value of [0, 11]) {
      await act(async () => { harness.form!.setValue("max_connections", value, { shouldDirty: true, shouldValidate: true }); });
      await submit();
      expect(onSubmit).not.toHaveBeenCalled();
      expect(field("max_connections").props.value).toBe(String(value));
    }
    expect(view!.root.findAllByType("p").some((item) => item.children.includes(translate("en", "users.form.validation.maxConnections")))).toBe(true);
  });

  it.each([
    { mode: "create", reseller: false, limit: 9 },
    { mode: "edit", reseller: false, limit: 10 },
    { mode: "create", reseller: true, limit: 10 },
    { mode: "edit", reseller: true, limit: 9 },
  ] as const)("saves cap $limit in $mode (reseller: $reseller)", async ({ mode, reseller, limit }) => {
    harness.reseller = reseller;
    const onSubmit = vi.fn<SubmitHandler>(async () => undefined);
    await mount({ mode, user: mode === "edit" ? stored : undefined, onSubmit });
    await act(async () => {
      harness.form!.setValue("username", "ConnectionFixture");
      harness.form!.setValue("node_ids", [1]);
      harness.form!.setValue("wireguard_enabled", true);
      harness.form!.setValue("max_connections", limit, { shouldDirty: true, shouldValidate: true });
    });
    await submit();
    expect(onSubmit).toHaveBeenCalledOnce();
    expect(formValuesToUserPayload(onSubmit.mock.calls[0][0], mode).max_connections).toBe(limit);
    expect(field("max_connections").props.max).toBe(10);
    await act(async () => { harness.form!.setValue("max_connections", 11, { shouldDirty: true, shouldValidate: true }); });
    await submit();
    expect(onSubmit).toHaveBeenCalledOnce();
  });

  it("refuses a speed above the panel maximum on that field", async () => {
    const onSubmit = vi.fn<SubmitHandler>(async () => undefined);
    await mount({ onSubmit });
    await act(async () => { harness.form!.setValue("speed_limit_value", 100_001, { shouldDirty: true, shouldValidate: true }); });
    await submit();
    expect(onSubmit).not.toHaveBeenCalled();
    expect(view!.root.findAllByType("p").some((item) => String(item.children.join("")).includes(translate("en", "users.form.validation.speedExceedsMax", { limit: "100000 Mbps" })))).toBe(true);
  });

  it("starts a create without managed limits at no expiry and an empty connection cap", async () => {
    await mount({ mode: "create", user: undefined, goCapabilities: { managedPolicies: false } });
    expect(harness.form!.getValues("expiry_type")).toBe("none");
    expect(harness.form!.getValues("max_connections")).toBeNull();
    expect(field("max_connections").props.value).toBe("");
  });
});
