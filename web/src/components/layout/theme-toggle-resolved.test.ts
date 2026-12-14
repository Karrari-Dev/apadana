import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const theme = vi.hoisted(() => ({
  theme: "system" as string | undefined,
  resolvedTheme: "dark" as string | undefined,
  setTheme: vi.fn(),
}));
vi.mock("next-themes", () => ({ useTheme: () => theme }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
import { ThemeToggle } from "./theme-toggle";

let view: ReactTestRenderer | undefined;
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.clearAllMocks();
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
});

describe("C15-F03 resolved theme first click", () => {
  for (const sample of [
    { preference: "system", resolved: "dark", next: "light" },
    { preference: "system", resolved: "light", next: "dark" },
    { preference: "dark", resolved: "dark", next: "light" },
    { preference: "light", resolved: "light", next: "dark" },
    { preference: "dark", resolved: undefined, next: "light" },
    { preference: undefined, resolved: undefined, next: "dark" },
  ]) {
    it(`${sample.preference}/${sample.resolved}: selects ${sample.next} on the first click`, async () => {
      theme.theme = sample.preference;
      theme.resolvedTheme = sample.resolved;
      await act(async () => { view = create(createElement(ThemeToggle)); });
      const button = view!.root.findByType("button");
      await act(async () => { button.props.onClick(); });
      expect(theme.setTheme).toHaveBeenCalledExactlyOnceWith(sample.next);
    });
  }
});
