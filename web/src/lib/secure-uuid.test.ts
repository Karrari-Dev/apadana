import { afterEach, describe, expect, it, vi } from "vitest";
import { secureRandomUUID } from "./secure-uuid";

afterEach(() => vi.unstubAllGlobals());

describe("secure UUID on both panel transports", () => {
  it("uses the native UUID method with its Crypto receiver when available", () => {
    const fallback = vi.fn();
    const source = {
      getRandomValues: fallback,
      randomUUID() {
        expect(this).toBe(source);
        return "12345678-1234-4234-8234-123456789abc";
      },
    };
    vi.stubGlobal("crypto", source);
    expect(secureRandomUUID()).toBe("12345678-1234-4234-8234-123456789abc");
    expect(fallback).not.toHaveBeenCalled();
  });

  it.each([
    [0, "00000000-0000-4000-8000-000000000000"],
    [255, "ffffffff-ffff-4fff-bfff-ffffffffffff"],
  ])("sets UUID v4 and RFC variant bits on HTTP random bytes %i", (fill, expected) => {
    const getRandomValues = vi.fn((bytes: Uint8Array) => bytes.fill(fill as number));
    vi.stubGlobal("crypto", { getRandomValues });
    expect(secureRandomUUID()).toBe(expected);
    expect(getRandomValues).toHaveBeenCalledOnce();
    expect(getRandomValues.mock.calls[0][0]).toHaveLength(16);
  });

  it("requests a fresh cryptographic buffer for each independent UUID", () => {
    let call = 0;
    const buffers: Uint8Array[] = [];
    vi.stubGlobal("crypto", {
      getRandomValues(bytes: Uint8Array) { buffers.push(bytes); return bytes.fill(++call); },
    });
    const first = secureRandomUUID();
    const second = secureRandomUUID();
    expect(second).not.toBe(first);
    expect(buffers[0]).not.toBe(buffers[1]);
  });

  it.each([undefined, {}])("fails closed when secure randomness is unavailable (%j)", (source) => {
    vi.stubGlobal("crypto", source);
    expect(() => secureRandomUUID()).toThrow("Secure random values are unavailable");
  });

  it("does not replace an error from the native cryptographic method", () => {
    const failure = new Error("fixture crypto failure");
    const fallback = vi.fn();
    vi.stubGlobal("crypto", { randomUUID() { throw failure; }, getRandomValues: fallback });
    expect(() => secureRandomUUID()).toThrow(failure);
    expect(fallback).not.toHaveBeenCalled();
  });

  it("does not replace an error from getRandomValues with insecure randomness", () => {
    const failure = new Error("fixture entropy failure");
    vi.stubGlobal("crypto", { getRandomValues() { throw failure; } });
    expect(() => secureRandomUUID()).toThrow(failure);
  });
});
