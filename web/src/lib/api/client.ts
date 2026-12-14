import type { ApiErrorBody } from "@/types/api";
import { panelAuth, readCsrfToken } from "@/lib/auth/session";
import { panelPath, resolvePanelPrefix } from "@/lib/panel-path";
import { isAlreadyOnAdminLogin } from "@/lib/static-ui";
import { isLoginRedirectSuppressed } from "@/lib/suppress-login-redirect";
import { fetchWithTimeout, API_FETCH_TIMEOUT_MS } from "@/lib/api/timeout";
import { getStoredLocale, t as translate } from "@/lib/i18n";

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
    public code = "",
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function ui(key: string, vars?: Record<string, string | number>): string {
  return translate(getStoredLocale(), key, vars);
}

export function apiText(key: string, vars?: Record<string, string | number>): string {
  return ui(key, vars);
}

function resolveApiPath(path: string): string {
  if (path.startsWith("http")) return path;
  const normalized = path.startsWith("/") ? path : `/${path}`;
  return normalized.startsWith("/api/v1") ? normalized : `/api/v1${normalized}`;
}

function isPublicApiPath(path: string): boolean {
  const resolved = resolveApiPath(path);
  return (
    resolved.startsWith("/api/v1/sub/") ||
    resolved.startsWith("/api/v1/settings/panel/subscription/public") ||
    resolved.startsWith("/api/v1/settings/panel/public")
  );
}

function withCsrf(headers: Headers, method: string): void {
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return;
  const csrf = readCsrfToken();
  if (csrf) {
    headers.set("X-CSRF-Token", csrf);
  }
}

function brandingMessage(detail: string): string | null {
  const raw = detail.replace(/^Value error,\s*/i, "").trim();
  if (
    detail === "INHERIT_LOCKED" ||
    raw === "INHERIT_LOCKED" ||
    detail === "subscription theme is inherited" ||
    raw === "subscription theme is inherited"
  ) {
    return ui("settings.subInheritLocked");
  }
  if (raw === "image is too large") return ui("settings.imageTooLarge");
  if (raw === "image file is empty" || raw.startsWith("image must be")) {
    return ui("settings.imageInvalid");
  }
  if (raw.includes("must be plain text") || raw.includes("must be a single line")) {
    return ui("settings.subPlainText");
  }
  if (raw.startsWith("support must be")) return ui("settings.subSupportInvalid");
  if (raw.startsWith("channel must be")) return ui("settings.subChannelInvalid");
  if (
    raw === "unsupported url" ||
    raw.startsWith("url must be") ||
    raw === "url is too long" ||
    raw.startsWith("url must not")
  ) {
    return ui("settings.subUrlHttps");
  }
  if (raw.includes("must be at most")) return ui("errors.validation");
  return null;
}

function formatDetail(detail: ApiErrorBody["detail"]): string | null {
  if (typeof detail === "string") {
    if (detail === "forbidden" || detail === "unauthorized" || detail === "not_found") {
      return ui(`errors.${detail === "not_found" ? "notFound" : detail}`);
    }
    if (detail === "node_not_found" || detail === "node not found") return ui("errors.nodeNotFound");
    if (detail === "role is not permitted" || detail === "admin required") return ui("errors.forbidden");
    if (detail === "reseller limit reached") return ui("errors.resellerLimit");
    if (detail === "L2TP password cannot start with @") return ui("errors.l2tpPasswordAt");
    if (detail === "ALLOCATION_CAP_REQUIRES_POOL") return ui("resellers.capAllocationRequiresPool");
    if (detail === "ALLOCATION_CAP_UNLIMITED_EXISTING") return ui("resellers.capAllocationUnlimitedUsers");
    if (detail === "ALLOCATION_CAP_POOL_TOO_SMALL") return ui("resellers.poolBelowAllocated");
    if (detail === "user request timed out; retry") return ui("errors.userRequestTimeout");
    if (detail === "user request canceled; retry") return ui("errors.userRequestCanceled");
    if (detail === "user storage failed") return ui("errors.userStorageFailed");
    if (detail === "saved user could not be read back; refresh") return ui("errors.userReadBack");
    if (detail === "invalid user request" || detail === "invalid user request fields" || detail === "invalid create request" || detail === "invalid user request body") return ui("errors.invalidUserRequest");
    if (detail === "requested user policy is not implemented") return ui("errors.userPolicyUnsupported");
    if (detail === "user operation conflicts; refresh current state") return ui("errors.userConflict");
    if (detail === "session_unavailable" || detail === "sessions unavailable" || detail === "sessions busy") {
      return ui("errors.sessionUnavailable");
    }
    return brandingMessage(detail) ?? knownDetail(detail);
  }
  if (Array.isArray(detail)) {
    const mapped = detail.map((item) => brandingMessage(item.msg) ?? knownDetail(item.msg));
    return mapped.every((item): item is string => item !== null) && mapped.length > 0 ? [...new Set(mapped)].join(", ") : ui("errors.validation");
  }
  if (detail && typeof detail === "object") {
    const err = typeof detail.error === "string" ? detail.error : "";
    const reason = typeof detail.reason === "string" ? detail.reason : "";
    if (reason) return knownDetail(reason);
    if (err) return knownDetail(err);
  }
  return null;
}

const detailKeys: Record<string, string> = {
  "authentication required": "errors.unauthorized",
  "insufficient scope": "errors.forbidden",
  "origin rejected": "errors.originRejected",
  "origin or CSRF rejected": "errors.originRejected",
  "request was rejected": "errors.originRejected",
  "not found": "errors.notFound",
  "user or node not found": "errors.notFound",
  "reseller not found": "errors.notFound",
  "rotation not found": "errors.notFound",
  "backup not found": "errors.notFound",
  "username already taken": "errors.usernameTaken",
  "username already exists": "errors.usernameTaken",
  "port is already in use": "errors.portInUse",
  "subscription port is not allowed": "errors.subscriptionPortInvalid",
  "users busy": "errors.busy",
  "configuration export busy": "errors.busy",
  "subscription busy": "errors.busy",
  "authentication temporarily busy": "errors.busy",
  "subscription changed; retry": "errors.busy",
  "reseller request conflict": "errors.userConflict",
  "strong If-Match revision is required": "errors.userConflict",
  "invalid settings": "errors.validation",
  "invalid request": "errors.validation",
  "invalid reseller request": "errors.validation",
  "invalid node request": "errors.validation",
  "invalid user identifier": "errors.validation",
  "invalid session filter": "errors.validation",
  "invalid log request": "errors.validation",
  "invalid node selector": "errors.validation",
  "invalid backup": "errors.backupInvalid",
  "backup failed": "errors.backupFailed",
  "traffic unavailable": "errors.unavailable",
  "nodes unavailable": "errors.unavailable",
  "logs unavailable": "errors.unavailable",
  "users unavailable": "errors.unavailable",
  "resellers unavailable": "errors.unavailable",
  "catalog unavailable": "errors.unavailable",
  "subscription unavailable": "errors.unavailable",
  "subscription is not active": "errors.unavailable",
  "openvpn unavailable": "errors.unavailable",
  "configuration export unavailable": "errors.unavailable",
  "authentication unavailable": "errors.unavailable",
  "agent file unavailable": "errors.unavailable",
  "two-factor verification unavailable": "errors.unavailable",
  "configuration has not been applied": "errors.notApplied",
  "restart could not be queued": "errors.notQueued",
  "listen was not queued": "errors.notQueued",
  "resync already requested; wait 30 seconds": "errors.resyncWait",
  "the node server refused the SSH login": "errors.sshRefused",
  "ssh private key is not accepted": "errors.sshKeyRejected",
  "invalid API key": "errors.invalidApiKey",
  "two-factor authentication is already enabled": "errors.twoFactorState",
  "two-factor authentication is not enabled": "errors.twoFactorState",
  "start two-factor setup before enabling": "errors.twoFactorState",
  "enter the current password and the authenticator code": "errors.twoFactorConfirm",
  "invalid username or password": "auth.invalidCredentials",
  "invalid two-factor code": "auth.invalidTotp",
  "two-factor code required": "auth.mfaRequired",
  "reseller account expired": "auth.resellerExpired",
};

const portDetails: Record<string, string> = {
  "is already in use": "errors.portNumberUsed",
  "is already in use by the panel": "errors.portNumberPanel",
  "is already assigned to a reseller": "errors.portNumberReseller",
  "is already assigned to another reseller": "errors.portNumberReseller",
  "is already assigned to the main panel": "errors.portNumberPanel",
  "is already assigned to the main panel or subscription": "errors.portNumberPanel",
  "is reserved for the node API": "errors.portNumberNode",
  "must not be shared by the reseller panel and subscription": "errors.portNumberSeparate",
  "is not available for a browser service": "errors.portNumberBrowser",
  "could not be reached; check the firewall": "errors.portNumberFirewall",
  "cannot be opened; check server permissions": "errors.portNumberPermissions",
  "cannot be checked before the listener is ready": "errors.portNumberUnavailable",
};

export function portErrorMessage(detail: string): string | null {
  const port = /^TCP port ([0-9]{1,5}) (.+)$/.exec(detail.trim());
  if (port) {
    const key = portDetails[port[2]];
    if (key) return ui(key, { port: port[1] });
  }
  return null;
}

function knownDetail(detail: string): string | null {
  const message = portErrorMessage(detail);
  if (message) return message;
  const key = detailKeys[detail.trim()];
  return key ? ui(key) : null;
}

async function parseErrorBody(
  response: Response,
): Promise<{ message: string; detail: ApiErrorBody["detail"] }> {
  const fallback =
    response.status === 401
      ? ui("errors.unauthorized")
      : response.status === 403
        ? ui("errors.forbidden")
        : response.status === 404
          ? ui("errors.notFound")
          : response.status >= 500
            ? ui("errors.serverError")
            : ui("errors.requestFailed");
  try {
    const body = (await response.json()) as ApiErrorBody;
    return { message: formatDetail(body.detail) || fallback, detail: body.detail };
  } catch {
    return { message: fallback, detail: undefined };
  }
}

function redirectToLogin(query: string): void {
  if (typeof window === "undefined") return;
  if (isLoginRedirectSuppressed()) return;
  void (async () => {
    const prefix = await resolvePanelPrefix();
    const login = panelPath(`/login?${query}`, prefix);
    const loginPath = login.split("?")[0] ?? "/login";
    if (isAlreadyOnAdminLogin(window.location.pathname, loginPath)) {
      return;
    }
    window.location.replace(`${window.location.origin}${login}`);
  })();
}

function redirectToLoginExpired(): void {
  panelAuth.logout();
  redirectToLogin("session=expired");
}

async function throwIfNotOk(response: Response, path: string): Promise<void> {
  if (response.ok) return;
  const { message, detail } = await parseErrorBody(response);
  if (response.status === 401) {
    if (!path.includes("/auth/") && !isPublicApiPath(path)) {
      redirectToLoginExpired();
    }
  }
  throw new ApiError(message, response.status, typeof detail === "string" ? detail.trim() : "");
}

export async function responseError(response: Response): Promise<ApiError> {
  const { message, detail } = await parseErrorBody(response);
  return new ApiError(message, response.status, typeof detail === "string" ? detail.trim() : "");
}

function networkApiError(error: unknown): ApiError {
  if (error instanceof DOMException && error.name === "AbortError") {
    return new ApiError(ui("errors.timedOut"), 0, "timed out");
  }
  const offline = typeof navigator !== "undefined" && !navigator.onLine;
  return new ApiError(ui(offline ? "errors.offline" : "errors.network"), 0, offline ? "offline" : "network");
}

async function request(
  path: string,
  init: RequestInit,
  timeoutMs: number,
  { accept, setJsonContentType }: { accept: string; setJsonContentType: boolean },
): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("Accept", accept);
  const isFormData = typeof FormData !== "undefined" && init.body instanceof FormData;
  if (setJsonContentType && !headers.has("Content-Type") && init.body && !isFormData) {
    headers.set("Content-Type", "application/json");
  }
  const method = (init.method ?? "GET").toUpperCase();
  withCsrf(headers, method);

  let response: Response;
  try {
    response = await fetchWithTimeout(
      resolveApiPath(path),
      { ...init, headers, credentials: "include" },
      timeoutMs,
    );
  } catch (error) {
    throw networkApiError(error);
  }
  await throwIfNotOk(response, path);
  return response;
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = API_FETCH_TIMEOUT_MS,
): Promise<T> {
  const response = await request(path, init, timeoutMs, {
    accept: "application/json",
    setJsonContentType: true,
  });
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}


export async function apiFetchWithTotal<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = API_FETCH_TIMEOUT_MS,
): Promise<{ items: T; total: number | null }> {
  const response = await request(path, init, timeoutMs, {
    accept: "application/json",
    setJsonContentType: true,
  });
  const raw = response.headers.get("x-total-count");
  const parsed = raw === null ? Number.NaN : Number.parseInt(raw, 10);
  return {
    items: (await response.json()) as T,
    total: Number.isFinite(parsed) ? parsed : null,
  };
}

export async function apiFetchBlob(
  path: string,
  init: RequestInit = {},
  timeoutMs = API_FETCH_TIMEOUT_MS,
): Promise<Blob> {
  const response = await request(path, init, timeoutMs, {
    accept: "application/gzip, application/octet-stream, */*",
    setJsonContentType: true,
  });
  return response.blob();
}
