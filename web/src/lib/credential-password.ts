const l2tpSeparators = new Set(["\r", "\n", "\t", "\v", "\f", "\u001c", "\u001d", "\u001e", "\u0085", "\u2028", "\u2029"]);

export function credentialPasswordRejected(protocol: "openvpn" | "anyconnect" | "l2tp", value: string): boolean {
  const text = value.trim();
  if (text.length === 0) return false;
  const chars = Array.from(text);
  if (chars.length < 4 || chars.length > 256) return true;
  for (const char of chars) {
    if (protocol === "l2tp") {
      if (l2tpSeparators.has(char)) return true;
    } else if (char === "\r" || char === "\n") {
      return true;
    }
  }
  return false;
}
