import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setDisplayPrefs } from "@/lib/display-time";
import { fromDateInputValue, fromExpiryDays } from "@/lib/user-expiry";
import type { ResellerListItem } from "@/types/api";

const api = vi.hoisted(() => ({
  list: vi.fn(), httpsStatus: vi.fn(), update: vi.fn(), create: vi.fn(),
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
const harness = vi.hoisted(() => ({ submit: undefined as (() => Promise<unknown>) | undefined }));
vi.mock("@tanstack/react-query", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@tanstack/react-query")>();
  return {
    ...actual,
    useMutation: (options: Parameters<typeof actual.useMutation>[0]) => {
      const mutation = actual.useMutation(options);
      if (options.mutationFn?.length === 0) {
        harness.submit = () => mutation.mutateAsync(undefined);
      }
      return mutation;
    },
  };
});
vi.mock("@/lib/api/endpoints", () => ({
  resellersApi: api, nodesApi: { list: async () => [] },
}));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/components/providers/i18n-provider", () => ({
  useI18n: () => ({ t: (key: string) => key }),
}));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/switch", () => ({ Switch: "switch" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "checkbox" }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/dropdown-select", () => ({
  DialogSelect: "select", DialogSelectGroup: "div",
}));
vi.mock("@/components/ui/unit-segment", () => ({
  QuantityWithUnit: "div", UnitSegment: "select",
}));
vi.mock("@/components/ui/display-time-preview", () => ({ DisplayTimePreview: "span" }));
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
  AlertDialogDescription: "p", AlertDialogFooter: "footer", AlertDialogHeader: "header",
  AlertDialogTitle: "h2",
}));
import { ResellersPageContent } from "./resellers-page-content";

let view: ReactTestRenderer | undefined;
let client: QueryClient;
let stored: ResellerListItem;
let sent: Record<string, unknown> | undefined;
const initial: ResellerListItem = {
  id: 1, admin_id: 7, username: "fixture-shop", is_active: true, max_users: 20,
  traffic_pool_bytes: null, cap_allocation: false,
  expires_at: "2035-05-10T10:30:00.123Z", expired: false,
  speed_limit_kbps: null, allowed_protocols: ["openvpn"], allowed_node_ids: [],
  note: "old note", last_login_at: null, created_at: "2025-01-01T00:00:00Z",
  panel_domain: "", panel_path_prefix: "", panel_port: 20443,
  sub_domain: "", sub_path_prefix: "", sub_port: 20444,
  stats: {
    user_count: 0, active_user_count: 0, usage_bytes: 0, allocated_bytes: 0,
    pool_exceeded: false, unlimited_user_count: 0,
  },
};
const input = async (id: string, value: string) => {
  await act(async () => { view!.root.findByProps({ id }).props.onChange({ target: { value } }); });
};
const mode = async (value: string) => {
  await act(async () => {
    view!.root.findByProps({ id: "resellerExpiryMode" }).props.onValueChange(value);
  });
};
async function open() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  client.setQueryData(["resellers"], [stored]);
  client.setQueryData(["resellers", "https-status"], { panel_https_locked: false });
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client }, createElement(ResellersPageContent)));
  });
  await act(async () => { await editMenuItem().props.onSelect(); });
}
async function save() {
  const button = view!.root.findAll((n) =>
    n.type === "button" && n.props.children === "resellers.saveChanges"
  );
  expect(button).toHaveLength(1);
  expect(button[0].props.disabled).not.toBe(true);
  await act(async () => { await harness.submit!().catch(() => undefined); });
}
function editMenuItem() {
  const items = view!.root.findAll((node) => typeof node.props.onSelect === "function" && ([] as unknown[]).concat(node.props.children).includes("resellers.edit"));
  expect(items).toHaveLength(1);
  return items[0];
}

beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.stubGlobal("window", { location: { hostname: "panel.invalid", port: "" }, localStorage: { getItem: () => null, setItem: () => undefined, removeItem: () => undefined } });
  vi.resetAllMocks();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2030-02-03T12:00:00Z"));
  setDisplayPrefs({ calendar: "gregorian", timezone: "utc", locale: "en" });
  stored = structuredClone(initial);
  sent = undefined;
  api.list.mockImplementation(async () => [stored]);
  api.httpsStatus.mockResolvedValue({ panel_https_locked: false });
  api.update.mockImplementation(async (_id, patch) => {
    sent = JSON.parse(JSON.stringify(patch));
    stored = { ...stored, ...sent };
    if (sent!.clear_expires_at) stored.expires_at = null;
    return stored;
  });
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  vi.unstubAllGlobals();
  client?.clear();
  vi.useRealTimers();
});

describe("reseller expiry edit fidelity", () => {
  for (const timezone of ["utc", "asia_tehran"] as const) {
    for (const expires of ["2035-05-10T10:30:00.123Z", "2020-05-10T10:30:00.123Z", null]) {
      for (const field of ["resellerNote", "resellerNewPassword"]) {
        it(`preserves untouched ${expires} when changing ${field} in ${timezone}`, async () => {
          setDisplayPrefs({ calendar: "gregorian", timezone, locale: "en" });
          stored.expires_at = expires;
          stored.expired = Boolean(expires && expires.startsWith("2020"));
          await open();
          await input(field, field === "resellerNote" ? "new note" : "FixturePassword34");
          await save();
          expect(api.update).toHaveBeenCalledOnce();
          expect(toast.error).not.toHaveBeenCalled();
          expect(stored.expires_at).toBe(expires);
          expect(sent).not.toHaveProperty("expires_at");
          expect(sent).not.toHaveProperty("clear_expires_at");
        });
      }
    }
  }
  it("validates an explicitly changed past date", async () => {
    await open();
    await input("resellerExpiresAt", "2020-01-01");
    await save();
    expect(api.update).not.toHaveBeenCalled();
    expect(toast.error).toHaveBeenCalled();
  });
  it("keeps end-of-day semantics for an explicitly chosen future date", async () => {
    await open();
    await input("resellerExpiresAt", "2036-04-12");
    await save();
    expect(sent!.expires_at).toBe(fromDateInputValue("2036-04-12"));
    expect(sent!.clear_expires_at).toBe(false);
  });
  it("explicitly clears expiry", async () => {
    await open();
    await mode("none");
    await save();
    expect(sent!.expires_at).toBeNull();
    expect(sent!.clear_expires_at).toBe(true);
  });
  it("uses and validates an explicitly entered duration", async () => {
    await open();
    await mode("days");
    await input("resellerExpiryDays", "bad");
    await save();
    expect(api.update).not.toHaveBeenCalled();
    await input("resellerExpiryDays", "7");
    await save();
    expect(sent!.expires_at).toBe(fromExpiryDays(7));
  });
});
