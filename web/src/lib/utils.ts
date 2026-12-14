import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import {
  formatInstant,
  fromZonedDateInputValue,
  getDisplayPrefs,
} from "@/lib/display-time";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return "—";
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1000)), units.length - 1);
  const value = bytes / 1000 ** i;
  return `${value.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

export function formatBinaryBytes(bytes: number | null | undefined): string {
  if (bytes == null || bytes <= 0) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** i;
  const decimals = i === 0 ? 0 : i >= 3 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[i]}`;
}

export function formatUsagePair(usedBytes: number, totalBytes: number): string {
  if (totalBytes <= 0) return "—";
  return `${formatBinaryBytes(usedBytes)} / ${formatBinaryBytes(totalBytes)}`;
}

export function formatMemoryUsage(usedBytes: number, totalBytes: number): string {
  if (totalBytes <= 0) return "—";
  const usedMib = Math.round(usedBytes / 1024 / 1024);
  return `${usedMib} MiB / ${formatBinaryBytes(totalBytes)}`;
}

export { formatDatePrecise } from "@/lib/display-time";

export function formatDate(value: string | null | undefined): string {
  return formatInstant(value);
}

export function localDateInputToIsoRange(value: string, endOfDay = false): string | undefined {
  return fromZonedDateInputValue(value, getDisplayPrefs(), endOfDay) ?? undefined;
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}
