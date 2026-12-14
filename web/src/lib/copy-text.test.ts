import { afterEach, describe, expect, it, vi } from "vitest";
import { copyTextToClipboard } from "@/lib/copy-text";

describe("copyTextToClipboard", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("uses clipboard.writeText when it succeeds", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    vi.stubGlobal("window", { isSecureContext: true });
    await copyTextToClipboard("hello");
    expect(writeText).toHaveBeenCalledWith("hello");
  });

  it("falls back to execCommand when clipboard API fails", async () => {
    const writeText = vi.fn().mockRejectedValue(new Error("denied"));
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    vi.stubGlobal("window", { isSecureContext: true });
    const host = {
      appendChild: vi.fn((node: HTMLElement) => node),
    };
    const textarea = {
      value: "",
      setAttribute: vi.fn(),
      style: { cssText: "" },
      focus: vi.fn(),
      select: vi.fn(),
      setSelectionRange: vi.fn(),
      remove: vi.fn(),
    };
    const execCommand = vi.fn(() => true);
    vi.stubGlobal("document", {
      querySelector: vi.fn(() => host),
      createElement: vi.fn(() => textarea),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      execCommand,
      body: host,
    });
    await copyTextToClipboard("journal-line");
    expect(writeText).toHaveBeenCalled();
    expect(textarea.value).toBe("journal-line");
    expect(execCommand).toHaveBeenCalledWith("copy");
    expect(host.appendChild).toHaveBeenCalled();
  });

  it("rejects empty text", async () => {
    await expect(copyTextToClipboard("")).rejects.toThrow("Nothing to copy");
  });
});
