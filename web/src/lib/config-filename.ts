const MAX_TEMPLATE_LENGTH = 64;
const WIREGUARD_MAX_BASE = 28;

function expandPlaceholders(template: string, username: string, nodeName: string): string {
  return template
    .replace(/\{username\}/gi, username.trim())
    .replace(/\{node\}/gi, nodeName.trim());
}

function stripSuffixFold(value: string, ext: string): string {
  let out = value.trim();
  const lowerExt = ext.toLowerCase();
  while (out.length >= ext.length && out.toLowerCase().endsWith(lowerExt)) {
    out = out.slice(0, out.length - ext.length).trim();
  }
  return out;
}

function trimEdgeChars(value: string, chars: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && chars.includes(value[start])) start += 1;
  while (end > start && chars.includes(value[end - 1])) end -= 1;
  return value.slice(start, end);
}

function sanitizeOpenVPN(value: string): string {
  let out = "";
  let prevDash = false;
  let prevSpace = false;
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f || '/\\:*?"<>|'.includes(ch)) {
      if (!prevDash && out.length > 0) {
        out += "-";
        prevDash = true;
        prevSpace = false;
      }
      continue;
    }
    if (ch === "-") {
      if (prevDash) continue;
      out += "-";
      prevDash = true;
      prevSpace = false;
      continue;
    }
    if (ch === " " || ch === "\t") {
      if (prevSpace || prevDash) continue;
      out += " ";
      prevSpace = true;
      prevDash = false;
      continue;
    }
    out += ch;
    prevDash = false;
    prevSpace = false;
  }
  let cleaned = trimEdgeChars(out, " .-");
  while (cleaned.includes("--")) cleaned = cleaned.replace(/--/g, "-");
  while (cleaned.includes(" - ")) cleaned = cleaned.replace(/ - /g, "-");
  cleaned = trimEdgeChars(cleaned, " .-");
  const chars = Array.from(cleaned);
  if (chars.length > MAX_TEMPLATE_LENGTH) {
    cleaned = trimEdgeChars(chars.slice(0, MAX_TEMPLATE_LENGTH).join(""), " .-");
  }
  return cleaned;
}

function sanitizeWireGuard(value: string): string {
  let out = "";
  let prevDash = false;
  for (const ch of value) {
    if (/[A-Za-z0-9_]/.test(ch)) {
      out += ch;
      prevDash = false;
      continue;
    }
    if (!prevDash && out.length > 0) {
      out += "-";
      prevDash = true;
    }
  }
  return trimEdgeChars(out, "-_");
}

export function renderOpenVPNFilename(template: string, username: string, nodeName: string): string {
  const trimmed = template.trim();
  if (!trimmed) {
    return `${sanitizeOpenVPN(username) || "apadana"}.ovpn`;
  }
  const expanded = stripSuffixFold(expandPlaceholders(trimmed, username, nodeName), ".ovpn");
  const base = sanitizeOpenVPN(expanded) || sanitizeOpenVPN(username) || "apadana";
  return `${base}.ovpn`;
}

export function renderWireGuardFilename(
  template: string,
  username: string,
  nodeName: string,
  index = 1,
  total = 1,
): string {
  const trimmed = template.trim();
  if (!trimmed) {
    const base = username || "apadana";
    if (total <= 1 || index <= 1) return `${base}.conf`;
    return `${base}-${index}.conf`;
  }
  const expanded = stripSuffixFold(expandPlaceholders(trimmed, username, nodeName), ".conf");
  let base = sanitizeWireGuard(expanded) || sanitizeWireGuard(username) || "apadana";
  if (base.length > WIREGUARD_MAX_BASE) {
    base = trimEdgeChars(base.slice(0, WIREGUARD_MAX_BASE), "-_") || "apadana";
  }
  if (total > 1 && index >= 1) {
    return `${base}-${index}.conf`;
  }
  return `${base}.conf`;
}
