import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@radix-ui/react-dialog", () => ({
  Root: "dialog-root", Trigger: "dialog-trigger", Portal: "dialog-portal",
  Overlay: "dialog-overlay", Content: "dialog-content", Close: "dialog-close",
  Title: "dialog-title", Description: "dialog-description",
}));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
import { DialogContent } from "./dialog";

class FocusTarget {
  isConnected = true;
  focus = vi.fn();
}
let view: ReactTestRenderer | undefined;
let opener: FocusTarget;
let target: FocusTarget;
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("HTMLElement", FocusTarget);
  opener = new FocusTarget(); target = new FocusTarget();
  vi.stubGlobal("document", { activeElement: opener });
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  vi.unstubAllGlobals();
});
async function mount(props: Parameters<typeof DialogContent>[0] = {}) {
  await act(async () => { view = create(createElement(DialogContent, props)); });
  return view!.root.find(node => String(node.type) === "dialog-content").props;
}
function event() { return { target, preventDefault: vi.fn() }; }

describe("opt-in form dialog focus policy", () => {
  it("focuses content without scrolling, then restores a connected controlled-dialog opener", async () => {
    const content = await mount({ initialFocus: "content" });
    const open = event(); content.onOpenAutoFocus(open);
    expect(open.preventDefault).toHaveBeenCalledOnce();
    expect(target.focus).toHaveBeenCalledWith({ preventScroll: true });
    const close = event(); content.onCloseAutoFocus(close);
    expect(close.preventDefault).toHaveBeenCalledOnce();
    expect(opener.focus).toHaveBeenCalledWith({ preventScroll: true });
  });
  it("preserves an explicit consumer open-focus callback instead of replacing its policy", async () => {
    const callback = vi.fn();
    const content = await mount({ initialFocus: "content", onOpenAutoFocus: callback });
    const open = event(); content.onOpenAutoFocus(open);
    expect(callback.mock.calls.length).toBe(1);
    expect(callback.mock.calls[0][0] === open).toBe(true);
    expect(open.preventDefault).not.toHaveBeenCalled();
    expect(target.focus).not.toHaveBeenCalled();
  });
  it("preserves an explicit consumer close-focus callback instead of restoring over it", async () => {
    const callback = vi.fn();
    const content = await mount({ initialFocus: "content", onCloseAutoFocus: callback });
    content.onOpenAutoFocus(event());
    const close = event(); content.onCloseAutoFocus(close);
    expect(callback.mock.calls.length).toBe(1);
    expect(callback.mock.calls[0][0] === close).toBe(true);
    expect(close.preventDefault).not.toHaveBeenCalled();
    expect(opener.focus).not.toHaveBeenCalled();
  });
  it("leaves default dialog and confirmation focus policies to Radix when not opted in", async () => {
    const content = await mount();
    const open = event(), close = event();
    content.onOpenAutoFocus(open); content.onCloseAutoFocus(close);
    expect(open.preventDefault).not.toHaveBeenCalled();
    expect(close.preventDefault).not.toHaveBeenCalled();
    expect(target.focus).not.toHaveBeenCalled();
    expect(opener.focus).not.toHaveBeenCalled();
  });
});
