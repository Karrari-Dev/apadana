import { createElement, type ReactNode } from "react";
import { act, create } from "react-test-renderer";
import { expect, it, vi } from "vitest";
import { ApiKeysManager } from "./api-keys-manager";

const mutate = vi.hoisted(() => vi.fn());

vi.mock("@tanstack/react-query", () => ({
  useQuery: () => ({ data: { items: [], grantable_scopes: ["users.read"] } }),
  useMutation: () => ({ mutate, isPending: false }),
  useQueryClient: () => ({}),
}));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ permissions: ["admin.full"] }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "input" }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ children, open }: { children: ReactNode; open: boolean }) => open ? children : null,
  DialogContent: "div", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
vi.mock("@/components/ui/alert-dialog", () => ({
  AlertDialog: () => null, AlertDialogAction: "button", AlertDialogCancel: "button", AlertDialogContent: "div",
  AlertDialogDescription: "p", AlertDialogFooter: "div", AlertDialogHeader: "header", AlertDialogTitle: "h2",
}));

it("identifies each missing API key field and permits a key without expiry", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  let view!: ReturnType<typeof create>;
  try {
    await act(async () => { view = create(createElement(ApiKeysManager)); });
    const createButtons = () => view.root.findAllByType("button").filter(({ children }) => children.includes("apiKeys.create"));
    await act(async () => createButtons()[0].props.onClick());
    await act(async () => createButtons().at(-1)?.props.onClick());
    expect(view.root.findByProps({ id: "api-key-name-error" }).props.children).toBe("apiKeys.nameRequired");
    expect(view.root.findByProps({ id: "api-key-scopes-error" }).props.children).toBe("apiKeys.scopesRequired");
    expect(mutate).not.toHaveBeenCalled();
    await act(async () => view.root.findByProps({ id: "api-key-name" }).props.onChange({ target: { value: "QA fixture" } }));
    const scope = view.root.findAllByType("input").find((node) => typeof node.props.onCheckedChange === "function");
    await act(async () => scope!.props.onCheckedChange(true));
    await act(async () => createButtons().at(-1)?.props.onClick());
    expect(mutate).toHaveBeenCalledOnce();
  } finally {
    if (view) await act(async () => view.unmount());
    vi.unstubAllGlobals();
  }
});
