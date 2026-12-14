export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export type DocumentedEndpoint = {
  method: HttpMethod;
  path: string;
  scope: string;
  summaryKey: string;
  query?: Record<string, string>;
  requestHeaders?: Record<string, string>;
  auth?: "session";
  status?: number;
  body?: unknown;
  response?: unknown;
};

export const DOCUMENTED_ENDPOINTS: DocumentedEndpoint[] = [
  {
    method: "GET",
    path: "/api/v1/users",
    scope: "users.read",
    summaryKey: "apiDocs.endpoints.usersList",
    query: { limit: "100", offset: "0", username: "optional", status: "active|disabled|deleted" },
    response: { items: [{ id: 1, username: "test_user", is_active: true }], next_cursor: null, limit: 100, offset: 0, total_count: 1 },
  },
  {
    method: "POST",
    path: "/api/v1/users",
    scope: "users.write",
    summaryKey: "apiDocs.endpoints.usersCreate",
    status: 201,
    requestHeaders: { "Idempotency-Key": "<new canonical UUID>" },
    body: {
      username: "test_user",
      node_ids: [1],
      openvpn_enabled: true,
      expiry_type: "duration_days",
      expiry_days: 30,
    },
    response: { id: 1, username: "test_user", is_active: true, openvpn_enabled: true },
  },
  {
    method: "GET",
    path: "/api/v1/users/{user_id}",
    scope: "users.read",
    summaryKey: "apiDocs.endpoints.usersGet",
    response: { id: 1, username: "test_user", is_active: true, usage_bytes: 0 },
  },
  {
    method: "PATCH",
    path: "/api/v1/users/{user_id}",
    scope: "users.write",
    summaryKey: "apiDocs.endpoints.usersUpdate",
    status: 202,
    requestHeaders: { "Idempotency-Key": "<new canonical UUID>", "If-Match": "<ETag from GET /api/v1/users/{user_id}>" },
    body: { is_active: false, note: "paused" },
    response: { id: 1, username: "test_user", is_active: false },
  },
  {
    method: "DELETE",
    path: "/api/v1/users/{user_id}",
    scope: "users.write",
    summaryKey: "apiDocs.endpoints.usersDelete",
    status: 202,
    requestHeaders: { "Idempotency-Key": "<new canonical UUID>", "If-Match": "<ETag from GET /api/v1/users/{user_id}>" },
    response: { id: 1, username: "test_user", is_active: false },
  },
  {
    method: "GET",
    path: "/api/v1/users/{user_id}/nodes",
    scope: "users.read",
    summaryKey: "apiDocs.endpoints.usersNodes",
    response: [{ id: 1, name: "panel-host", status: "active" }],
  },
  {
    method: "GET",
    path: "/api/v1/nodes",
    scope: "nodes.read",
    summaryKey: "apiDocs.endpoints.nodesList",
    response: [{ id: 1, name: "panel-host", status: "active", is_panel_host: true }],
  },
  {
    method: "GET",
    path: "/api/v1/nodes/{node_id}",
    scope: "nodes.read",
    summaryKey: "apiDocs.endpoints.nodesGet",
    response: { id: 1, name: "panel-host", status: "active" },
  },
  {
    method: "GET",
    path: "/api/v1/sessions",
    scope: "stats.read",
    summaryKey: "apiDocs.endpoints.sessionsList",
    query: { active_only: "true", limit: "100" },
    response: [{ session_id: "wireguard:abc", username: "test_user", protocol: "wireguard", active: true }],
  },
  {
    method: "POST",
    path: "/api/v1/sessions/disconnect",
    scope: "users.write",
    summaryKey: "apiDocs.endpoints.sessionsDisconnect",
    body: { session_id: "wireguard:abc" },
    status: 202,
    response: { accepted: false, pending: true, session_id: "wireguard:abc", message: "disconnecting" },
  },
  {
    method: "GET",
    path: "/api/v1/traffic/summary",
    scope: "stats.read",
    summaryKey: "apiDocs.endpoints.trafficSummary",
    response: { total_users: 10, active_users: 3, total_bytes: 0, traffic_today: 0, traffic_today_down: 0, traffic_today_up: 0 },
  },
  {
    method: "GET",
    path: "/api/v1/traffic/users/{user_id}",
    scope: "stats.read",
    summaryKey: "apiDocs.endpoints.trafficUser",
    response: { user_id: 1, username: "test_user", total_bytes: 0 },
  },
  {
    method: "POST",
    path: "/api/v1/traffic/users/{user_id}/reset",
    scope: "users.write",
    summaryKey: "apiDocs.endpoints.trafficReset",
    status: 202,
    requestHeaders: { "Idempotency-Key": "<new canonical UUID>", "If-Match": "<ETag from GET /api/v1/users/{user_id}>" },
  },
  {
    method: "GET",
    path: "/api/v1/api-keys",
    scope: "api_keys.read",
    auth: "session",
    summaryKey: "apiDocs.endpoints.apiKeysList",
    response: { items: [{ id: 1, name: "bot", prefix: "apadana_abcd1234", scopes: ["users.read"] }], max_active: 10 },
  },
  {
    method: "POST",
    path: "/api/v1/api-keys",
    scope: "api_keys.write",
    auth: "session",
    summaryKey: "apiDocs.endpoints.apiKeysCreate",
    body: { name: "sales-bot", scopes: ["users.read", "users.write"], expires_in_days: 365 },
    response: { id: 1, name: "sales-bot", key: "apadana_…", prefix: "apadana_abcd1234" },
  },
  {
    method: "DELETE",
    path: "/api/v1/api-keys/{key_id}",
    scope: "api_keys.write",
    auth: "session",
    summaryKey: "apiDocs.endpoints.apiKeysRevoke",
    response: { id: 1, name: "sales-bot", prefix: "apadana_abcd1234" },
  },
  {
    method: "POST",
    path: "/api/v1/api-keys/{key_id}/rotate",
    scope: "api_keys.write",
    auth: "session",
    summaryKey: "apiDocs.endpoints.apiKeysRotate",
    response: { id: 2, key: "apadana_…", rotated_from_id: 1 },
  },
];

export const API_KEY_HEADER = "X-API-Key";
export const API_KEY_PLACEHOLDER = "YOUR_KEY";
export const DEFAULT_RATE_LIMIT_PER_MINUTE = 120;
