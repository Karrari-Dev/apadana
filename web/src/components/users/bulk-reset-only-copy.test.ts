import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { t as translate } from "@/lib/i18n";

const context = vi.hoisted(() => ({ locale: "en" as "en" | "fa" }));
const api = vi.hoisted(() => ({
  listBulkTemplates: vi.fn(), createBulkTemplate: vi.fn(), deleteBulkTemplate: vi.fn(),
  bulkCreate: vi.fn(), bulkAction: vi.fn(), bulkActionJobStatus: vi.fn(), bulkScopeIds: vi.fn(),
}));
const notification = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), message: vi.fn() }));
function tr(key: string, vars?: Record<string, string | number>) { return translate(context.locale, key, vars); }
vi.mock("@/lib/api/endpoints", () => ({ usersApi: api }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ allowedProtocols: null, isReseller: false, scopeReady: true, me: undefined }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: tr }) }));
vi.mock("sonner", () => ({ toast: notification }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "input" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/textarea", () => ({ Textarea: "textarea" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/unit-segment", () => ({ QuantityWithUnit: "quantity", UnitSegment: "select" }));
vi.mock("@/components/users/bulk-progress-banner", () => ({ BulkProgressBanner: "div" }));
vi.mock("@/components/ui/tabs", () => ({ Tabs: "div", TabsContent: "section", TabsList: "div", TabsTrigger: "button" }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
import { BulkOperationsDialog } from "@/components/users/bulk-operations-dialog";

let view: ReactTestRenderer | undefined;
let client: QueryClient;
function text(value: ReactTestInstance | string): string {
  return typeof value === "string" ? value : value.children.map(text).join("");
}
function button(label: string) {
  const found = view!.root.findAllByType("button").filter((part) => text(part).trim() === label);
  expect(found).toHaveLength(1);
  return found[0];
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
  api.listBulkTemplates.mockResolvedValue([]);
  api.bulkAction.mockResolvedValue({ job_id: "synthetic-reset-job", status: "pending", target_count: 1 });
  api.bulkActionJobStatus.mockResolvedValue({ job_id: "synthetic-reset-job", status: "completed", target_count: 1,
    processed_count: 1, failed_count: 0, errors: [], warnings: [] });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  client?.clear();
});

const contract = {
  en: { disabled: /disabled accounts stay disabled/i, separate: /enable.*separately/i,
    single: "This zeros all usage counters for this user. If the account was disabled (for example after hitting the data limit), it will be activated again." },
  fa: { disabled: /حساب‌های غیرفعال، غیرفعال می‌مانند/, separate: /جداگانه فعال کنید/,
    single: "همه شمارنده‌های مصرف این کاربر صفر می‌شود. اگر حساب غیرفعال بود (مثلاً بعد از رسیدن به سقف حجم)، دوباره فعال می‌شود." },
};
describe("C07-F05 approved bulk traffic-only contract", () => {
  for (const locale of ["en", "fa"] as const) {
    it(`${locale}: quick-bulk copy states preserved disabled status while intentional single reset remains explicit`, () => {
      const copy = translate(locale, "users.dialogs.bulkResetDesc");
      expect(copy).toMatch(contract[locale].disabled);
      expect(copy).toMatch(contract[locale].separate);
      expect(translate(locale, "users.dialogs.resetTrafficDesc")).toBe(contract[locale].single);
    });
    it(`${locale}: blank bulk range and missing nodes show inline errors`, async () => {
      context.locale = locale;
      client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      await act(async () => {
        view = create(createElement(QueryClientProvider, { client }, createElement(BulkOperationsDialog, {
          open: true, onOpenChange: vi.fn(), onComplete: vi.fn(), selectedUserIds: [],
          assignableNodes: [], assignableNodesReady: true, initialTab: "create",
        })));
      });
      for (const id of ["bulk-prefix", "bulk-start", "bulk-count", "bulk-expiry-days"]) {
        await act(async () => { view!.root.findByProps({ id }).props.onChange({ target: { value: "" } }); });
      }
      const submit = button(translate(locale, "users.bulkDialog.createCount", { count: 0 }));
      expect(submit.props.disabled).toBe(false);
      await act(async () => { submit.props.onClick(); });
      for (const id of ["bulk-prefix", "bulk-start", "bulk-count", "bulk-expiry-days", "bulk-node-selection"]) {
        expect(text(view!.root.findByProps({ id: id + "-error" }))).not.toMatch(/^users\./);
      }
      expect(api.bulkCreate).not.toHaveBeenCalled();
      expect(notification.error).not.toHaveBeenCalled();
    });
    it(`${locale}: actual dialog confirms traffic-only and produces reset job without enabling`, async () => {
      context.locale = locale;
      client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      client.setQueryData(["bulk-templates"], []);
      const complete = vi.fn();
      await act(async () => {
        view = create(createElement(QueryClientProvider, { client }, createElement(BulkOperationsDialog, {
          open: true, onOpenChange: vi.fn(), onComplete: complete, selectedUserIds: [17],
          assignableNodes: [], initialTab: "modify",
        })));
      });
      await act(async () => { view!.root.findByProps({ id: "bulk-action" }).props.onValueChange("reset_traffic"); });
      await act(async () => { button(translate(locale, "users.bulkDialog.confirmResetBtn")).props.onClick(); });
      expect(api.bulkAction).not.toHaveBeenCalled();
      const confirmation = translate(locale, "users.bulkDialog.confirmReset");
      expect(text(view!.root)).toContain(confirmation);
      expect(confirmation).toMatch(contract[locale].separate);
      expect(confirmation).toMatch(locale === "en" ? /account status stays unchanged/i : /وضعیت حساب تغییر نمی‌کند/);
      await act(async () => { button(translate(locale, "users.resetTraffic")).props.onClick(); });
      expect(api.bulkAction).toHaveBeenCalledTimes(1);
      expect(api.bulkAction.mock.calls[0][0]).toEqual({ action: "reset_traffic", scope: "selected", user_ids: [17] });
      expect(api.bulkActionJobStatus).toHaveBeenCalledWith("synthetic-reset-job");
      expect(complete).toHaveBeenCalledTimes(1);
      expect(notification.error).not.toHaveBeenCalled();
      expect(api.bulkCreate).not.toHaveBeenCalled();
      expect(api.bulkScopeIds).not.toHaveBeenCalled();
    });
  }
});
