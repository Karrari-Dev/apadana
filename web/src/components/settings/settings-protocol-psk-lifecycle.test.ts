import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type {
  ProtocolSettingsRead,
  ProtocolSettingsUpdateResult,
  PskRotationProgress,
} from "@/types/api";

const io = vi.hoisted(() => ({
  apply: vi.fn(), progress: vi.fn(), read: vi.fn(), success: vi.fn(), warning: vi.fn(),
  info: vi.fn(), error: vi.fn(), translate: vi.fn(), cache: vi.fn(), invalidate: vi.fn(),
}));
const state = vi.hoisted(() => ({
  protocol: {} as ProtocolSettingsRead,
  current: undefined as PskRotationProgress | undefined,
  queryFn: undefined as (() => Promise<PskRotationProgress | null>) | undefined,
}));

vi.mock("@tanstack/react-query", () => ({
  useQueryClient: () => ({ setQueryData: io.cache, invalidateQueries: io.invalidate }),
  useQuery: ({ queryKey, queryFn }: {
    queryKey: unknown[];
    queryFn: () => Promise<PskRotationProgress | null>;
  }) => {
    if (queryKey[0] === "settings" && queryKey[1] === "l2tp-psk-rotation") {
      state.queryFn = queryFn;
      return { data: state.current, isLoading: false, isError: false };
    }
    return {
      data: queryKey[0] === "settings" && queryKey[1] === "protocols"
        ? { protocols: [state.protocol] } : undefined,
      isLoading: false, isError: false,
    };
  },
}));
vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: { updateProtocolQuick: io.apply, pskRotation: io.progress, protocol: io.read },
  nodesApi: {}, systemApi: {},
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

function operation(id: string, sequence: number, status: string): PskRotationProgress {
  return {
    id, sequence, status, total: 3,
    applied: status === "applied" ? 3 : 1,
    pending: status === "applied" ? 0 : 2,
    failed: 0, superseded: 0, hosts: [],
  };
}

beforeEach(() => {
  vi.resetAllMocks();
  io.translate.mockImplementation((key: string) => key);
  io.invalidate.mockResolvedValue(undefined);
  state.current = undefined;
  state.queryFn = undefined;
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

async function mount() {
  await act(async () => { view = create(createElement(SettingsProtocolsPanel)); });
}

async function refresh(progress: PskRotationProgress) {
  state.current = progress;
  await act(async () => { view!.update(createElement(SettingsProtocolsPanel)); });
}

async function submit(value = "new-synthetic-value") {
  if (!view) await mount();
  const input = view!.root.findByProps({ id: "l2tp-ipsec-psk" });
  await act(async () => { input.props.onChange({ target: { value } }); });
  const button = view!.root.findAllByType("button").find(
    (node) => node.children.includes("settingsProtocols.pskApply"),
  )!;
  expect(button.props.disabled).toBe(false);
  await act(async () => {
    button.props.onClick();
    await Promise.resolve();
    await Promise.resolve();
  });
}

async function apply(progress: PskRotationProgress, value?: string) {
  const response: ProtocolSettingsUpdateResult = {
    protocol: "l2tp", restarted: false, service_status: "active", settings: state.protocol,
    message: "accepted", failed_hosts: [], psk_rotation: progress, psk_rotation_id: progress.id,
  };
  io.apply.mockResolvedValueOnce(response);
  await submit(value);
}

function progressText() {
  return view!.root.findByProps({ role: "status" }).findAllByType("p")
    .map((paragraph) => paragraph.children.filter((part) => typeof part === "string").join(""))
    .join(" ");
}

it("keeps a newer PATCH pending operation when cached current query has an older sequence", async () => {
  const older = operation("a".repeat(32), 4, "applied");
  state.current = older;
  await mount();
  await apply(operation("b".repeat(32), 5, "pending"));
  await refresh({ ...older });
  expect(io.apply).toHaveBeenCalledOnce();
  expect(progressText()).toContain("settingsProtocols.pskPropagationPending");
  expect(progressText()).not.toContain("settingsProtocols.pskPropagationComplete");
  expect(io.info).not.toHaveBeenCalledWith("settingsProtocols.pskSuperseded");
  expect(io.success).not.toHaveBeenCalledWith("settingsProtocols.pskUpdated");
});

it("announces its exact applied operation once and never substitutes another operation's success", async () => {
  const first = operation("a".repeat(32), 10, "pending");
  await apply(first);
  await refresh({ ...first, status: "applied", applied: 3, pending: 0 });
  await refresh({ ...first, status: "applied", applied: 3, pending: 0 });
  expect(io.success).toHaveBeenCalledExactlyOnceWith("settingsProtocols.pskUpdated");

  await apply(operation("c".repeat(32), 12, "pending"), "another-synthetic-value");
  await refresh(operation("d".repeat(32), 13, "applied"));
  expect(io.apply).toHaveBeenCalledTimes(2);
  expect(io.success).toHaveBeenCalledExactlyOnceWith("settingsProtocols.pskUpdated");
  expect(io.info).toHaveBeenCalledWith("settingsProtocols.pskSuperseded");
});

it("refetches current progress after a lost PATCH reply without announcing applied work", async () => {
  state.current = operation("a".repeat(32), 1, "applied");
  io.progress.mockResolvedValue(operation("b".repeat(32), 2, "pending"));
  io.invalidate.mockImplementation(async ({ queryKey }: { queryKey: unknown[] }) => {
    if (queryKey[0] === "settings" && queryKey[1] === "l2tp-psk-rotation") {
      expect(state.queryFn).toBeTypeOf("function");
      state.current = (await state.queryFn!()) ?? undefined;
      view!.update(createElement(SettingsProtocolsPanel));
    }
  });
  io.apply.mockRejectedValueOnce(new Error("fixture reply lost"));
  await submit();
  expect(io.apply).toHaveBeenCalledOnce();
  expect(io.invalidate).toHaveBeenCalledWith({
    queryKey: ["settings", "l2tp-psk-rotation"],
  });
  expect(io.progress).toHaveBeenCalledExactlyOnceWith("current");
  expect(progressText()).toContain("settingsProtocols.pskPropagationPending");
  expect(progressText()).not.toContain("settingsProtocols.pskPropagationComplete");
  expect(io.error).toHaveBeenCalledWith("settingsProtocols.pskUpdateFailed");
  expect(io.success).not.toHaveBeenCalledWith("settingsProtocols.pskUpdated");
});
