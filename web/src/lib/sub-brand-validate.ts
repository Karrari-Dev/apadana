import { httpsHref, telegramHref } from "@/lib/subscription-apps";

const MARKUP = /[<>&]/;
const BARE_USER = /^@?[A-Za-z][A-Za-z0-9_]{4,31}$/;

export type BrandFieldIssues = {
  name?: boolean;
  welcome?: boolean;
  support?: boolean;
  channel?: boolean;
};

export function hasPlainTextIssue(value: string, allowNewline = false): boolean {
  if (MARKUP.test(value)) return true;
  if (!allowNewline && /[\r\n]/.test(value)) return true;
  for (const ch of value) {
    if (allowNewline && ch === "\n") continue;
    const code = ch.charCodeAt(0);
    if (code < 32 || code === 127 || ch === "\u2028" || ch === "\u2029") return true;
  }
  return false;
}

export function isValidSupportContact(value: string): boolean {
  const text = value.trim();
  if (!text) return true;
  return telegramHref(text) != null;
}

export function isValidChannelUrl(value: string): boolean {
  const text = value.trim();
  if (!text) return true;
  if (BARE_USER.test(text)) return false;
  return telegramHref(text) != null;
}

export function isValidAppUrl(value: string): boolean {
  const text = value.trim();
  if (!text) return true;
  return httpsHref(text) != null;
}

export function brandFieldIssues(row: {
  name: string;
  welcome_text: string;
  support_contact: string;
  channel_url: string;
}): BrandFieldIssues {
  const issues: BrandFieldIssues = {};
  if (hasPlainTextIssue(row.name, false)) issues.name = true;
  if (hasPlainTextIssue(row.welcome_text, true)) issues.welcome = true;
  if (!isValidSupportContact(row.support_contact)) issues.support = true;
  if (!isValidChannelUrl(row.channel_url)) issues.channel = true;
  return issues;
}

export function hasBrandIssues(issues: BrandFieldIssues): boolean {
  return Boolean(issues.name || issues.welcome || issues.support || issues.channel);
}
