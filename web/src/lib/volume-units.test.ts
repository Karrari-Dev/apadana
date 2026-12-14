import { describe, expect, it } from "vitest";
import {
  bytesToVolume,
  resolveVolumeBytes,
  volumeToApiPayload,
  volumeToBytes,
} from "./volume-units";

describe("volume units", () => {
  it("keeps stored bytes when the SI display is unchanged", () => {
    const original = 1_234_567_890;
    const shown = bytesToVolume(original);
    expect(shown.value).toBe(1.235);
    expect(shown.unit).toBe("gb");
    expect(volumeToBytes(shown.value, shown.unit)).toBeGreaterThan(original);
    expect(resolveVolumeBytes(shown.value, shown.unit, original)).toBe(original);
    expect(volumeToApiPayload(shown.value, shown.unit, original)).toEqual({
      data_limit_bytes: original,
    });
  });

  it("uses the new bytes when the operator changes the displayed value", () => {
    expect(resolveVolumeBytes(2, "gb", 1_234_567_890)).toBe(2_000_000_000);
  });

  it("treats empty as unlimited", () => {
    expect(resolveVolumeBytes(null, "gb", 1_000_000_000)).toBeNull();
    expect(volumeToApiPayload(null, "gb")).toEqual({
      data_limit_bytes: null,
      data_limit_gb: null,
      data_limit_mb: null,
    });
  });
});
