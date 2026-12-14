import { createElement, createRef } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/components/providers/i18n-provider", () => ({
  useI18n: () => ({ t: (key: string) => key }),
}));
import { PasswordInput } from "./password-input";
import { Input } from "./input";

let view: ReactTestRenderer | undefined;
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
});

describe("password visibility without changing form behavior", () => {
  it("starts masked with an accessible non-submit button linked to its native input", async () => {
    await act(async () => { view = create(createElement(PasswordInput, { id: "current-password" })); });
    const input = view!.root.findByType("input");
    const button = view!.root.findByType("button");
    expect(input.props.type).toBe("password");
    expect(button.props.type).toBe("button");
    expect(button.props["aria-controls"]).toBe(input.props.id);
    expect(button.props["aria-pressed"]).toBe(false);
    expect(button.props["aria-label"]).toBe("common.showSensitiveValue");
  });

  it("reveals and hides the same uncontrolled field without changing its value or firing onChange", async () => {
    const onChange = vi.fn();
    await act(async () => { view = create(createElement(PasswordInput, { defaultValue: "synthetic", onChange })); });
    const input = view!.root.findByType("input");
    await act(async () => view!.root.findByType("button").props.onClick());
    expect(view!.root.findByType("input")).toBe(input);
    expect(input.props.type).toBe("text");
    expect(input.props.defaultValue).toBe("synthetic");
    expect(view!.root.findByType("button").props["aria-label"]).toBe("common.hideSensitiveValue");
    await act(async () => view!.root.findByType("button").props.onClick());
    expect(input.props.type).toBe("password");
    expect(onChange).not.toHaveBeenCalled();
  });

  it("forwards the native input ref, form name, autocomplete and event handlers", async () => {
    const ref = createRef<HTMLInputElement>();
    const native = { tagName: "INPUT" };
    const onChange = vi.fn();
    const onBlur = vi.fn();
    await act(async () => { view = create(createElement(PasswordInput, {
      ref, name: "password", autoComplete: "current-password", onChange, onBlur,
    }), { createNodeMock: (element) => element.type === "input" ? native : null }); });
    const input = view!.root.findByType("input");
    expect(ref.current).toBe(native);
    expect(input.props.name).toBe("password");
    expect(input.props.autoComplete).toBe("current-password");
    expect(input.props.onChange).toBe(onChange);
    expect(input.props.onBlur).toBe(onBlur);
  });

  it("hides immediately and disables the toggle when an MFA transition disables credentials", async () => {
    await act(async () => { view = create(createElement(PasswordInput)); });
    await act(async () => view!.root.findByType("button").props.onClick());
    await act(async () => view!.update(createElement(PasswordInput, { disabled: true })));
    expect(view!.root.findByType("input").props.type).toBe("password");
    expect(view!.root.findByType("button").props.disabled).toBe(true);
    await act(async () => view!.update(createElement(PasswordInput, { disabled: false })));
    expect(view!.root.findByType("input").props.type).toBe("password");
  });

  it("keeps independent field state and unique generated controls", async () => {
    await act(async () => { view = create(createElement("div", null, createElement(PasswordInput), createElement(PasswordInput))); });
    const inputs = view!.root.findAllByType("input");
    const buttons = view!.root.findAllByType("button");
    expect(inputs[0].props.id).not.toBe(inputs[1].props.id);
    await act(async () => buttons[0].props.onClick());
    expect(inputs.map(input => input.props.type)).toEqual(["text", "password"]);
  });

  it("preserves caller styles and reserves space for the visibility control", async () => {
    await act(async () => { view = create(createElement(PasswordInput, { style: { height: 48 }, className: "existing-field" })); });
    expect(view!.root.findByType("input").props.style).toEqual({ height: 48, paddingInlineEnd: "2.75rem" });
    expect(view!.root.findByType("input").props.className).toContain("existing-field");
  });

  it("preserves pointer focus for mouse users without suppressing touch interactions", async () => {
    await act(async () => { view = create(createElement(PasswordInput)); });
    const preventDefault = vi.fn();
    view!.root.findByType("button").props.onPointerDown({ pointerType: "mouse", preventDefault });
    expect(preventDefault).toHaveBeenCalledOnce();
    preventDefault.mockClear();
    view!.root.findByType("button").props.onPointerDown({ pointerType: "touch", preventDefault });
    expect(preventDefault).not.toHaveBeenCalled();
  });

  it("leaves ordinary Input fields unchanged", async () => {
    await act(async () => { view = create(createElement(Input, { type: "email", name: "email" })); });
    expect(view!.root.findByType("input").props.type).toBe("email");
    expect(view!.root.findAllByType("button")).toHaveLength(0);
  });
});
