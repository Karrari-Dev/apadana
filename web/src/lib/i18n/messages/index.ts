import { en } from "./en";
import { fa } from "./fa";

export { en, fa };

export const messages = { en, fa } as const;

export function flattenKeys(obj: Record<string, unknown>, prefix = ""): string[] {
  const keys: string[] = [];
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      const record = value as Record<string, unknown>;
      const isPlural = typeof record.one === "string" && typeof record.other === "string";
      if (isPlural) {
        keys.push(path);
      } else {
        keys.push(...flattenKeys(record, path));
      }
    } else {
      keys.push(path);
    }
  }
  return keys;
}

function assertKeyParity(): void {
  const enKeys = new Set(flattenKeys(en));
  const faKeys = new Set(flattenKeys(fa));

  const missingInFa = [...enKeys].filter((key) => !faKeys.has(key));
  const missingInEn = [...faKeys].filter((key) => !enKeys.has(key));

  if (missingInFa.length > 0 || missingInEn.length > 0) {
    const parts: string[] = [];
    if (missingInFa.length > 0) parts.push(`missing in fa: ${missingInFa.join(", ")}`);
    if (missingInEn.length > 0) parts.push(`missing in en: ${missingInEn.join(", ")}`);
    throw new Error(`i18n key parity mismatch — ${parts.join(" | ")}`);
  }
}

assertKeyParity();
