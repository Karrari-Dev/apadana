
export type VolumeUnit = "gb" | "mb";

const BYTES_PER_MB = 1_000_000;
const BYTES_PER_GB = 1_000_000_000;

export function volumeToBytes(
  value: number | null | undefined,
  unit: VolumeUnit,
): number | null {
  if (value == null || Number.isNaN(value) || value <= 0) return null;
  if (unit === "gb") return Math.round(value * BYTES_PER_GB);
  return Math.round(value * BYTES_PER_MB);
}

export function bytesToVolume(bytes: number | null | undefined): {
  value: number | null;
  unit: VolumeUnit;
} {
  if (bytes == null || bytes <= 0) return { value: null, unit: "gb" };
  const gb = bytes / BYTES_PER_GB;
  if (gb >= 1) return { value: Math.round(gb * 1000) / 1000, unit: "gb" };
  return { value: Math.round((bytes / BYTES_PER_MB) * 100) / 100, unit: "mb" };
}

export function isUnchangedVolumeDisplay(
  value: number | null | undefined,
  unit: VolumeUnit,
  originalBytes: number | null | undefined,
): boolean {
  if (originalBytes == null || originalBytes <= 0) return false;
  const bytes = volumeToBytes(value, unit);
  if (bytes == null) return false;
  const shown = bytesToVolume(originalBytes);
  return bytes === volumeToBytes(shown.value, shown.unit);
}

export function resolveVolumeBytes(
  value: number | null | undefined,
  unit: VolumeUnit,
  originalBytes?: number | null,
): number | null {
  const bytes = volumeToBytes(value, unit);
  if (bytes == null) return null;
  if (isUnchangedVolumeDisplay(value, unit, originalBytes)) {
    return originalBytes ?? bytes;
  }
  return bytes;
}

export function volumeToApiPayload(
  value: number | null | undefined,
  unit: VolumeUnit,
  originalBytes?: number | null,
): {
  data_limit_bytes?: number | null;
  data_limit_gb?: number | null;
  data_limit_mb?: number | null;
} {
  const bytes = resolveVolumeBytes(value, unit, originalBytes);
  if (bytes == null) {
    return { data_limit_bytes: null, data_limit_gb: null, data_limit_mb: null };
  }
  return { data_limit_bytes: bytes };
}
