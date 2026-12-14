export const API_FETCH_TIMEOUT_MS = 20_000;

export const BULK_API_TIMEOUT_MS = 600_000;

export const PANEL_BACKUP_DOWNLOAD_TIMEOUT_MS = 600_000;

export const PANEL_BACKUP_EXPORT_TIMEOUT_MS = 600_000;

export const PROTOCOL_SETTINGS_TIMEOUT_MS = 160_000;

export const PROTOCOL_PSK_TIMEOUT_MS = 180_000;

export const SUBSCRIPTION_PORT_APPLY_TIMEOUT_MS = 100_000;

export const PANEL_SSL_TIMEOUT_MS = 420_000;

export function fetchWithTimeout(
  input: RequestInfo | URL,
  init: RequestInit = {},
  timeoutMs = API_FETCH_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const signal = init.signal
    ? mergeAbortSignals(init.signal, controller.signal)
    : controller.signal;

  return fetch(input, { ...init, signal }).finally(() => clearTimeout(timer));
}

function mergeAbortSignals(a: AbortSignal, b: AbortSignal): AbortSignal {
  if (a.aborted) return a;
  if (b.aborted) return b;
  const merged = new AbortController();
  const abort = () => merged.abort();
  a.addEventListener("abort", abort);
  b.addEventListener("abort", abort);
  return merged.signal;
}
