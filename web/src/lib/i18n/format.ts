import type { Locale } from "./index";
import { formatInstant } from "@/lib/display-time";



export function formatNumber(value: number, locale: Locale): string {
  const intlLocale = locale === "fa" ? "fa-IR-u-nu-latn" : "en-US";
  return new Intl.NumberFormat(intlLocale).format(value);
}

export function formatDate(date: Date | number | string, locale: Locale): string {
  const value = date instanceof Date ? date : new Date(date);
  return formatInstant(value, { locale, dateOnly: true, suffix: false });
}

export function formatDateTime(date: Date | number | string, locale: Locale): string {
  const value = date instanceof Date ? date : new Date(date);
  return formatInstant(value, { locale });
}
