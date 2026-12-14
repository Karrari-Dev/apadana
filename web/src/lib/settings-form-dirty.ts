
export function trimmedFieldEqual(
  current: string | undefined,
  baseline: string | undefined,
): boolean {
  return (current ?? "").trim() === (baseline ?? "").trim();
}

export function portFieldEqual(current: unknown, baseline: unknown): boolean {
  const a = Number(current);
  const b = Number(baseline);
  if (!Number.isFinite(a) || !Number.isFinite(b)) {
    return String(current ?? "") === String(baseline ?? "");
  }
  return a === b;
}

export function portFieldChanged(current: unknown, baseline: unknown): boolean {
  return !portFieldEqual(current, baseline);
}

export const numberInputRegisterOptions = { valueAsNumber: true } as const;
