import type { Locale } from "@/lib/i18n";

export type DisplayCalendar = "jalali" | "gregorian";
export type DisplayTimezone = "asia_tehran" | "utc";

export interface DisplayTimePrefs {
  calendar: DisplayCalendar;
  timezone: DisplayTimezone;
  locale: Locale;
}

export const DISPLAY_TZ_IANA: Record<DisplayTimezone, string> = {
  asia_tehran: "Asia/Tehran",
  utc: "UTC",
};

export const DEFAULT_DISPLAY_PREFS: DisplayTimePrefs = {
  calendar: "jalali",
  timezone: "asia_tehran",
  locale: "en",
};

export const DISPLAY_TIME_STORAGE_KEY = "apadana-display-time";

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

export function normalizeDisplayCalendar(value: unknown): DisplayCalendar {
  return value === "gregorian" ? "gregorian" : "jalali";
}

export function normalizeDisplayTimezone(value: unknown): DisplayTimezone {
  return value === "utc" ? "utc" : "asia_tehran";
}

export function readCachedDisplayPrefs(): Pick<DisplayTimePrefs, "calendar" | "timezone"> {
  if (typeof window === "undefined") {
    return { calendar: DEFAULT_DISPLAY_PREFS.calendar, timezone: DEFAULT_DISPLAY_PREFS.timezone };
  }
  try {
    const raw = window.localStorage.getItem(DISPLAY_TIME_STORAGE_KEY);
    if (!raw) {
      return { calendar: DEFAULT_DISPLAY_PREFS.calendar, timezone: DEFAULT_DISPLAY_PREFS.timezone };
    }
    const parsed = JSON.parse(raw) as { calendar?: unknown; timezone?: unknown };
    return {
      calendar: normalizeDisplayCalendar(parsed.calendar),
      timezone: normalizeDisplayTimezone(parsed.timezone),
    };
  } catch {
    return { calendar: DEFAULT_DISPLAY_PREFS.calendar, timezone: DEFAULT_DISPLAY_PREFS.timezone };
  }
}

function persistDisplayPrefs(prefs: DisplayTimePrefs): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(
    DISPLAY_TIME_STORAGE_KEY,
    JSON.stringify({ calendar: prefs.calendar, timezone: prefs.timezone }),
  );
}

function initialLocale(): Locale {
  if (typeof document !== "undefined") {
    const lang = document.documentElement.lang?.slice(0, 2);
    if (lang === "fa" || lang === "en") return lang;
  }
  return DEFAULT_DISPLAY_PREFS.locale;
}

let modulePrefs: DisplayTimePrefs = {
  ...DEFAULT_DISPLAY_PREFS,
  ...readCachedDisplayPrefs(),
  locale: initialLocale(),
};

export function getDisplayPrefs(): DisplayTimePrefs {
  return modulePrefs;
}

export function setDisplayPrefs(partial: Partial<DisplayTimePrefs>): DisplayTimePrefs {
  const next: DisplayTimePrefs = {
    calendar: partial.calendar
      ? normalizeDisplayCalendar(partial.calendar)
      : modulePrefs.calendar,
    timezone: partial.timezone
      ? normalizeDisplayTimezone(partial.timezone)
      : modulePrefs.timezone,
    locale: partial.locale === "fa" || partial.locale === "en" ? partial.locale : modulePrefs.locale,
  };
  modulePrefs = next;
  persistDisplayPrefs(next);
  return next;
}

export function parseUtcInstant(value: string): Date {
  const trimmed = value.trim();
  if (!trimmed) return new Date(Number.NaN);
  const utcLabel = trimmed.match(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2})(?::(\d{2}))? UTC$/);
  if (utcLabel) {
    return new Date(`${utcLabel[1]}T${utcLabel[2]}:${utcLabel[3] ?? "00"}Z`);
  }
  if (/[zZ]|[+-]\d{2}:\d{2}$/.test(trimmed)) {
    return new Date(trimmed);
  }
  const normalized = trimmed.includes("T") ? trimmed : trimmed.replace(" ", "T");
  return new Date(`${normalized}Z`);
}

export function ianaTimeZone(prefs: DisplayTimePrefs = modulePrefs): string {
  return DISPLAY_TZ_IANA[prefs.timezone];
}

export function timezoneSuffix(prefs: DisplayTimePrefs = modulePrefs): string {
  if (prefs.timezone === "utc") return "UTC";
  return prefs.locale === "fa" ? "تهران" : "Tehran";
}

function intlTag(prefs: DisplayTimePrefs): string {
  const lang = prefs.locale === "fa" ? "fa-IR" : "en-GB";
  const calendar = prefs.calendar === "jalali" ? "persian" : "gregory";
  return `${lang}-u-ca-${calendar}-nu-latn`;
}

export type ZonedParts = {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
};

export function zonedParts(date: Date, timeZone: string): ZonedParts {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).formatToParts(date);
  const get = (type: Intl.DateTimeFormatPartTypes): number => {
    const raw = parts.find((part) => part.type === type)?.value;
    return Number(raw);
  };
  return {
    year: get("year"),
    month: get("month"),
    day: get("day"),
    hour: get("hour"),
    minute: get("minute"),
    second: get("second"),
  };
}

export function fromZonedWallTime(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  timeZone: string,
): Date {
  const wanted = Date.UTC(year, month - 1, day, hour, minute, second);
  let utc = wanted;
  for (let i = 0; i < 3; i += 1) {
    const seen = zonedParts(new Date(utc), timeZone);
    const asIf = Date.UTC(seen.year, seen.month - 1, seen.day, seen.hour, seen.minute, seen.second);
    const diff = wanted - asIf;
    if (diff === 0) break;
    utc += diff;
  }
  return new Date(utc);
}

export type FormatInstantOptions = {
  seconds?: boolean;
  dateOnly?: boolean;
  locale?: Locale;
  timeZone?: string;
  suffix?: boolean;
  prefs?: DisplayTimePrefs;
};

function resolvePrefs(options?: FormatInstantOptions): DisplayTimePrefs {
  const base = options?.prefs ?? modulePrefs;
  if (options?.locale === "fa" || options?.locale === "en") {
    return { ...base, locale: options.locale };
  }
  return base;
}

function partValue(
  parts: Intl.DateTimeFormatPart[],
  type: Intl.DateTimeFormatPartTypes,
): string {
  return parts.find((part) => part.type === type)?.value ?? "";
}

function clockHms(hour: string, minute: string, second?: string): string {
  const digits = (value: string) => value.replace(/\D/g, "");
  const h = digits(hour).padStart(2, "0");
  const m = digits(minute).padStart(2, "0");
  if (second == null) return `${h}:${m}`;
  return `${h}:${m}:${digits(second).padStart(2, "0")}`;
}

function formatFromParts(
  date: Date,
  prefs: DisplayTimePrefs,
  timeZone: string,
  options?: FormatInstantOptions,
): string {
  const withSeconds = !options?.dateOnly && options?.seconds !== false;
  const parts = new Intl.DateTimeFormat(intlTag(prefs), {
    timeZone,
    year: "numeric",
    month: "long",
    day: "numeric",
    ...(options?.dateOnly
      ? {}
      : {
          hour: "2-digit",
          minute: "2-digit",
          ...(withSeconds ? { second: "2-digit" as const } : {}),
          hourCycle: "h23",
        }),
  }).formatToParts(date);
  const dateText = `${partValue(parts, "day")} ${partValue(parts, "month")} ${partValue(parts, "year")}`;
  if (options?.dateOnly) return dateText;
  const timeText = clockHms(
    partValue(parts, "hour"),
    partValue(parts, "minute"),
    withSeconds ? partValue(parts, "second") : undefined,
  );
  const sep = prefs.locale === "fa" ? "، " : ", ";
  const formatted = `${dateText}${sep}${timeText}`;
  const showSuffix = options?.suffix ?? true;
  if (!showSuffix) return formatted;
  return `${formatted} ${timezoneSuffix(prefs)}`;
}

export function formatInstant(
  value: string | Date | null | undefined,
  options?: FormatInstantOptions,
): string {
  if (value == null || value === "") return "—";
  const date = value instanceof Date ? value : parseUtcInstant(String(value));
  if (Number.isNaN(date.getTime())) return "—";
  const prefs = resolvePrefs(options);
  const timeZone = options?.timeZone ?? ianaTimeZone(prefs);
  return formatFromParts(date, prefs, timeZone, options);
}

export function formatDatePrecise(
  value: string | Date | null | undefined,
  options?: Omit<FormatInstantOptions, "seconds">,
): string {
  return formatInstant(value, { ...options, seconds: true });
}

export function toZonedDatetimeLocalValue(
  iso: string | null | undefined,
  prefs: DisplayTimePrefs = modulePrefs,
): string {
  if (!iso) return "";
  const date = parseUtcInstant(iso);
  if (Number.isNaN(date.getTime())) return "";
  const parts = zonedParts(date, ianaTimeZone(prefs));
  return `${parts.year}-${pad(parts.month)}-${pad(parts.day)}T${pad(parts.hour)}:${pad(parts.minute)}:${pad(parts.second)}`;
}

export function fromZonedDatetimeLocalValue(
  local: string | null | undefined,
  prefs: DisplayTimePrefs = modulePrefs,
): string | null {
  if (!local?.trim()) return null;
  const match = local
    .trim()
    .match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/);
  if (!match) return null;
  const [, year, month, day, hour, minute, second] = match;
  return fromZonedWallTime(
    Number(year),
    Number(month),
    Number(day),
    Number(hour),
    Number(minute),
    Number(second ?? "0"),
    ianaTimeZone(prefs),
  ).toISOString();
}

export function toZonedDateInputValue(
  iso: string | null | undefined,
  prefs: DisplayTimePrefs = modulePrefs,
): string {
  if (!iso) return "";
  const date = parseUtcInstant(iso);
  if (Number.isNaN(date.getTime())) return "";
  const parts = zonedParts(date, ianaTimeZone(prefs));
  return `${parts.year}-${pad(parts.month)}-${pad(parts.day)}`;
}

export function fromZonedDateInputValue(
  date: string | null | undefined,
  prefs: DisplayTimePrefs = modulePrefs,
  endOfDay = true,
): string | null {
  if (!date?.trim()) return null;
  const match = date.trim().match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (![year, month, day].every((n) => Number.isFinite(n))) return null;
  const instant = fromZonedWallTime(
    year,
    month,
    day,
    endOfDay ? 23 : 0,
    endOfDay ? 59 : 0,
    endOfDay ? 59 : 0,
    ianaTimeZone(prefs),
  );
  if (endOfDay) {
    return new Date(instant.getTime() + 999).toISOString();
  }
  return instant.toISOString();
}

export function fromZonedExpiryDays(
  days: number,
  prefs: DisplayTimePrefs = modulePrefs,
): string | null {
  if (!Number.isInteger(days) || days < 1 || days > 3650) return null;
  const now = zonedParts(new Date(), ianaTimeZone(prefs));
  const noonUtc = Date.UTC(now.year, now.month - 1, now.day, 12, 0, 0);
  const shifted = new Date(noonUtc);
  shifted.setUTCDate(shifted.getUTCDate() + days);
  return fromZonedWallTime(
    shifted.getUTCFullYear(),
    shifted.getUTCMonth() + 1,
    shifted.getUTCDate(),
    23,
    59,
    59,
    ianaTimeZone(prefs),
  ).toISOString();
}

export type TrafficBucketRange = "daily" | "weekly" | "monthly";

export function formatUtcBucketLabel(
  isoDate: string,
  range: TrafficBucketRange,
  prefs: DisplayTimePrefs = modulePrefs,
): string {
  const date = new Date(`${isoDate}T00:00:00Z`);
  if (Number.isNaN(date.getTime())) return isoDate;
  const options: Intl.DateTimeFormatOptions = {
    timeZone: "UTC",
    year: "numeric",
    month: "long",
  };
  if (range !== "monthly") options.day = "numeric";
  if (range === "daily") options.weekday = "long";
  const parts = new Intl.DateTimeFormat(intlTag(prefs), options).formatToParts(date);
  const month = partValue(parts, "month");
  const year = partValue(parts, "year");
  if (range === "monthly") return `${month} ${year}`;
  const day = partValue(parts, "day");
  if (range === "weekly") return `${day} ${month} ${year}`;
  return `${partValue(parts, "weekday")} ${day} ${month} ${year}`;
}

export function formatUtcBucketShort(
  isoDate: string,
  range: TrafficBucketRange,
  prefs: DisplayTimePrefs = modulePrefs,
): string {
  const date = new Date(`${isoDate}T00:00:00Z`);
  if (Number.isNaN(date.getTime())) return isoDate;
  const options: Intl.DateTimeFormatOptions = {
    timeZone: "UTC",
    month: "long",
  };
  if (range === "monthly") options.year = "numeric";
  else options.day = "numeric";
  const parts = new Intl.DateTimeFormat(intlTag(prefs), options).formatToParts(date);
  if (range === "monthly") return partValue(parts, "month");
  return `${partValue(parts, "day")} ${partValue(parts, "month")}`;
}
