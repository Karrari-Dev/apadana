import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { t as translate, type Locale } from "@/lib/i18n";

const context = vi.hoisted(() => ({ locale: "en" as "en" | "fa" }));
const api = vi.hoisted(() => ({ listNodes: vi.fn(), assignedNodes: vi.fn() }));
const scope = vi.hoisted(() => ({
  allowedProtocols: null as string[] | null, isReseller: false, scopeReady: true,
  me: undefined as undefined | {
    cap_allocation: boolean; traffic_pool_bytes: number | null; speed_limit_kbps: number | null;
    stats: { unlimited_user_count: number; allocated_bytes: number };
  },
}));
function tr(key: string, vars?: Record<string, string | number>) {
  return translate(context.locale, key, vars);
}
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: tr }) }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => scope }));
vi.mock("@/lib/api/endpoints", () => ({
  nodesApi: { list: api.listNodes }, usersApi: { listNodes: api.assignedNodes },
}));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "input" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/textarea", () => ({ Textarea: "textarea" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/unit-segment", () => ({ QuantityWithUnit: "quantity", UnitSegment: "select" }));
vi.mock("@/components/ui/display-time-preview", () => ({ DisplayTimePreview: () => null }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
import { UserFormDialog } from "./user-form-dialog";

let view: ReactTestRenderer | undefined;
let client: QueryClient;
const onSubmit = vi.fn();
const loadNodes = vi.fn(async () => []);
async function mount(locale: Locale) {
  context.locale = locale;
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["user-form-nodes", "create", "copy-fixture"], []);
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client }, createElement(UserFormDialog, {
      open: true, mode: "create", nodesScopeKey: "copy-fixture", loadNodes,
      onOpenChange: vi.fn(), onSubmit,
    })));
  });
}
function text(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map(text).join("");
}
function fieldHint(id: string): string {
  const input = view!.root.findByProps({ id });
  let field = input.parent;
  while (field && !(field.type === "div" && field.findAll((node) =>
    node.type === "label" && node.props.htmlFor === id).length === 1)) field = field.parent;
  expect(field).not.toBeNull();
  const hints = field!.findAllByType("p");
  expect(hints).toHaveLength(1);
  return text(hints[0]);
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.clearAllMocks();
  api.listNodes.mockResolvedValue([]); api.assignedNodes.mockResolvedValue([]);
  scope.isReseller = false; scope.me = undefined;
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  client?.clear();
  expect(onSubmit).not.toHaveBeenCalled();
  expect(api.listNodes).not.toHaveBeenCalled();
  expect(api.assignedNodes).not.toHaveBeenCalled();
});

describe("C07-F06 field-specific policy help", () => {
  for (const locale of ["en", "fa"] as const) {
    for (const id of ["data_limit_value", "max_connections"] as const) {
      it(`${locale}: ${id} explains unlimited without a speed-direction claim`, async () => {
        await mount(locale);
        const hint = fieldHint(id);
        expect(hint).toMatch(locale === "en" ? /empty/i : /خالی/);
        expect(hint).not.toMatch(/download|upload|دانلود|آپلود/i);
        expect(hint).not.toMatch(/^users\./);
      });
    }
    it(`${locale}: shows an inline localized error for a blank username`, async () => {
      await mount(locale);
      await act(async () => { await view!.root.findByType("form").props.onSubmit(); });
      const field = view!.root.findByProps({ id: "username" });
      expect(field.props["aria-invalid"]).toBe(true);
      expect(text(view!.root.findByProps({ id: "username-error" }))).toBe(
        translate(locale, "users.form.validation.usernameRequired"),
      );
    });
    it(`${locale}: speed retains the per-connection bidirectional explanation`, async () => {
      await mount(locale);
      const hint = fieldHint("speed_limit_value");
      expect(hint).toMatch(locale === "en" ? /download/i : /دانلود/);
      expect(hint).toMatch(locale === "en" ? /upload/i : /آپلود/);
    });
    it(`${locale}: allocated reseller volume retains its existing required-volume guidance`, async () => {
      scope.isReseller = true;
      scope.me = {
        cap_allocation: true, traffic_pool_bytes: null, speed_limit_kbps: null,
        stats: { unlimited_user_count: 0, allocated_bytes: 0 },
      };
      await mount(locale);
      expect(fieldHint("data_limit_value")).toBe(translate(locale, "users.form.volumeRequiredHint"));
    });
  }
});
