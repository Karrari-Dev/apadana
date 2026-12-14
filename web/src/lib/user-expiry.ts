import type { User } from "@/types/api";
import { formatDate } from "@/lib/utils";
import {
  fromZonedDateInputValue,
  fromZonedDatetimeLocalValue,
  fromZonedExpiryDays,
  toZonedDateInputValue,
  toZonedDatetimeLocalValue,
} from "@/lib/display-time";

export type ExpiryType = "fixed" | "duration_days" | "first_connection" | "none";

export type UserExpiryFields = Pick<
  User,
  "expiry_date" | "expiry_on_first_connect" | "expiry_duration_days"
>;

export const EXPIRY_DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const MINUTE_MS = 60_000;

type Translate = (key: string, vars?: Record<string, string | number>) => string;


export function inferExpiryType(user: User): ExpiryType {
  if (user.expiry_type) return user.expiry_type;
  if (user.expiry_on_first_connect) return "first_connection";
  if (!user.expiry_date) return "none";
  return "fixed";
}

export function toDatetimeLocalValue(iso: string | null | undefined): string {
  return toZonedDatetimeLocalValue(iso);
}

export function fromDatetimeLocalValue(local: string | null | undefined): string | null {
  return fromZonedDatetimeLocalValue(local);
}

export function toDateInputValue(iso: string | null | undefined): string {
  return toZonedDateInputValue(iso);
}

export function fromDateInputValue(date: string | null | undefined): string | null {
  return fromZonedDateInputValue(date);
}

export function fromExpiryDays(days: number): string | null {
  return fromZonedExpiryDays(days);
}

export function remainingExpiryMs(user: UserExpiryFields, now = Date.now()): number | null {
  if (user.expiry_on_first_connect || !user.expiry_date) return null;
  const end = new Date(user.expiry_date).getTime();
  if (Number.isNaN(end)) return null;
  return end - now;
}

export function userExpiryAbsoluteLabel(user: UserExpiryFields): string | undefined {
  if (user.expiry_on_first_connect || !user.expiry_date) return undefined;
  const label = formatDate(user.expiry_date);
  return label === "—" ? undefined : label;
}

export function formatUserExpiry(
  user: UserExpiryFields,
  t: Translate,
  now = Date.now(),
): string {
  if (user.expiry_on_first_connect) {
    return t("users.detail.firstConnectExpiry", { days: user.expiry_duration_days ?? "—" });
  }
  if (!user.expiry_date) return "∞";
  const ms = remainingExpiryMs(user, now);
  if (ms == null) return "—";
  if (ms <= 0) return t("users.detail.expired");
  if (ms >= EXPIRY_DAY_MS) {
    return t("users.expiry.days", { count: Math.floor(ms / EXPIRY_DAY_MS) });
  }
  const hours = Math.floor(ms / HOUR_MS);
  const minutes = Math.floor((ms % HOUR_MS) / MINUTE_MS);
  if (hours > 0 && minutes > 0) {
    return t("users.expiry.hoursMinutes", { hours, minutes });
  }
  if (hours > 0) {
    return t("users.expiry.hours", { count: hours });
  }
  return t("users.expiry.minutes", { count: Math.max(1, minutes) });
}

export function expiryDaysRemaining(user: UserExpiryFields, now = Date.now()): number | null {
  const ms = remainingExpiryMs(user, now);
  if (ms == null) return null;
  return Math.max(0, Math.ceil(ms / EXPIRY_DAY_MS));
}
