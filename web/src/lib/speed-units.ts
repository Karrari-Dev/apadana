
export type SpeedUnit = "mbps" | "kbps";

const KBPS_PER_MBPS = 1_000;

export const MAX_SPEED_LIMIT_KBPS = 100_000_000;

export function kbpsToSpeed(kbps: number | null | undefined): {
  value: number | null;
  unit: SpeedUnit;
} {
  if (kbps == null || kbps <= 0) return { value: null, unit: "mbps" };
  const mbps = kbps / KBPS_PER_MBPS;
  if (mbps >= 1) {
    const value = Number.isSafeInteger(kbps) && kbps <= MAX_SPEED_LIMIT_KBPS
      ? mbps
      : Math.round(mbps * 100) / 100;
    return { value, unit: "mbps" };
  }
  return { value: Math.round(kbps), unit: "kbps" };
}

export function speedToApiPayload(
  value: number | null | undefined,
  unit: SpeedUnit,
): { speed_limit_kbps: number | null } {
  if (value == null || Number.isNaN(value) || value <= 0) {
    return { speed_limit_kbps: null };
  }
  const kbps = unit === "mbps" ? Math.round(value * KBPS_PER_MBPS) : Math.round(value);
  return { speed_limit_kbps: kbps > 0 ? kbps : null };
}

export function formatSpeedLimit(kbps: number | null | undefined): string {
  if (kbps == null || kbps <= 0) return "∞";
  const { value, unit } = kbpsToSpeed(kbps);
  if (value == null) return "∞";
  if (unit === "mbps") {
    const display = Math.round(value * 100) / 100;
    return `${display % 1 === 0 ? display.toFixed(0) : display.toFixed(2)} Mbps`;
  }
  return `${value.toLocaleString()} Kbps`;
}
