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

export type ApiDocsContext = {
  isReseller: boolean;
  allowTieredSpeed?: boolean;
  allowedProtocols?: readonly string[] | null;
  resellerEnforcedTieredSpeed?: boolean;
};

const ALL_PROTOCOLS = ["openvpn", "wireguard", "anyconnect", "l2tp"] as const;

function protocolFieldsFor(allowed?: readonly string[] | null): Record<string, boolean> {
  const list = allowed == null ? [...ALL_PROTOCOLS] : allowed.map((p) => p.toLowerCase());
  const out: Record<string, boolean> = {};
  if (list.includes("openvpn")) out.openvpn_enabled = true;
  if (list.includes("wireguard")) out.wireguard_enabled = true;
  if (list.includes("anyconnect")) out.anyconnect_enabled = true;
  if (list.includes("l2tp") || list.includes("l2tp_ipsec")) out.l2tp_ipsec_enabled = true;
  if (Object.keys(out).length === 0) out.openvpn_enabled = true;
  return out;
}

const SAMPLE_CUSTOM_TIERED_SPEED = {
  enabled: true,
  mode: "gb",
  window: "24h",
  tiers: [
    { threshold: 20, speed_mbps: 10 },
    { threshold: 50, speed_mbps: 3 },
  ],
};

const SAMPLE_ADMIN_TIERED_SPEED = {
  enabled: true,
  preset_id: null,
  mode: "gb",
  window: "24h",
  tiers: [
    { threshold: 20, speed_mbps: 10 },
    { threshold: 50, speed_mbps: 3 },
  ],
};

export function getDocumentedEndpoints(ctx: ApiDocsContext): DocumentedEndpoint[] {
  const protoFlags = protocolFieldsFor(ctx.isReseller ? ctx.allowedProtocols : null);
  const showUserTieredInWrite = !ctx.isReseller || Boolean(ctx.allowTieredSpeed);
  const showUserTieredInRead = !ctx.isReseller || Boolean(ctx.allowTieredSpeed) || Boolean(ctx.resellerEnforcedTieredSpeed);
  const tieredWriteSample = ctx.isReseller ? SAMPLE_CUSTOM_TIERED_SPEED : SAMPLE_ADMIN_TIERED_SPEED;

  const userCreateBody: Record<string, unknown> = {
    username: "test_user",
    node_ids: [1],
    ...protoFlags,
    speed_limit_kbps: 20000,
    ...(showUserTieredInWrite ? { tiered_speed: tieredWriteSample } : {}),
    expiry_type: "duration_days",
    expiry_days: 30,
  };

  const userCreateResponse: Record<string, unknown> = {
    id: 1,
    username: "test_user",
    is_active: true,
    ...protoFlags,
    speed_limit_kbps: 20000,
    ...(showUserTieredInRead
      ? {
          tiered_speed: {
            enabled: showUserTieredInWrite,
            mode: "gb",
            window: "24h",
            tiers: showUserTieredInWrite ? tieredWriteSample.tiers : [],
            active_tier_index: -1,
            effective_speed_kbps: 20000,
            window_used_bytes: 0,
            ...(ctx.resellerEnforcedTieredSpeed ? { enforced_by_reseller: true } : {}),
          },
        }
      : {}),
  };

  const userUpdateBody: Record<string, unknown> = {
    is_active: false,
    note: "paused",
    ...(showUserTieredInWrite ? { tiered_speed: tieredWriteSample } : {}),
  };

  const sharedEndpoints: DocumentedEndpoint[] = [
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
      body: userCreateBody,
      response: userCreateResponse,
    },
    {
      method: "GET",
      path: "/api/v1/users/{user_id}",
      scope: "users.read",
      summaryKey: "apiDocs.endpoints.usersGet",
      response: {
        id: 1,
        username: "test_user",
        is_active: true,
        usage_bytes: 0,
        speed_limit_kbps: 20000,
        ...(showUserTieredInRead
          ? {
              tiered_speed: {
                enabled: showUserTieredInWrite,
                mode: "gb",
                window: "24h",
                tiers: showUserTieredInWrite ? tieredWriteSample.tiers : [],
                active_tier_index: -1,
                effective_speed_kbps: 20000,
                window_used_bytes: 0,
                ...(ctx.resellerEnforcedTieredSpeed ? { enforced_by_reseller: true } : {}),
              },
            }
          : {}),
      },
    },
    {
      method: "PATCH",
      path: "/api/v1/users/{user_id}",
      scope: "users.write",
      summaryKey: "apiDocs.endpoints.usersUpdate",
      status: 202,
      requestHeaders: { "Idempotency-Key": "<new canonical UUID>", "If-Match": "<ETag from GET /api/v1/users/{user_id}>" },
      body: userUpdateBody,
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
    ...((!ctx.isReseller || (ctx.allowedProtocols ?? [...ALL_PROTOCOLS]).includes("openvpn"))
      ? [
          {
            method: "GET" as const,
            path: "/api/v1/users/{user_id}/openvpn/config?node_id=1&transport=udp",
            scope: "users.read",
            summaryKey: "apiDocs.endpoints.usersOpenvpnConfig",
            response: {
              username: "test_user",
              node_id: 1,
              filename: "test_user-udp.ovpn",
              content: "client\nproto udp\nremote vpn.example.com 41194\n...",
              password: "<generated>",
            },
          },
        ]
      : []),
  ];

  const resellerSelfEndpoints: DocumentedEndpoint[] = [
    {
      method: "GET",
      path: "/api/v1/resellers/me",
      scope: "users.read",
      auth: "session",
      summaryKey: "apiDocs.endpoints.resellerMe",
      response: {
        username: "reseller_1",
        max_users: 100,
        traffic_pool_bytes: 500000000000,
        speed_limit_kbps: 20000,
        allow_tiered_speed: Boolean(ctx.allowTieredSpeed),
        tiered_speed: {
          enabled: Boolean(ctx.resellerEnforcedTieredSpeed),
          mode: "gb",
          window: "24h",
          tiers: ctx.resellerEnforcedTieredSpeed ? SAMPLE_CUSTOM_TIERED_SPEED.tiers : [],
        },
        allowed_protocols: ctx.allowedProtocols ?? [...ALL_PROTOCOLS],
        allowed_node_ids: [1],
      },
    },
    {
      method: "GET",
      path: "/api/v1/resellers/me/nodes",
      scope: "users.read",
      auth: "session",
      summaryKey: "apiDocs.endpoints.resellerMeNodes",
      response: [{ id: 1, name: "panel-host", status: "active" }],
    },
  ];

  const adminOnlyEndpoints: DocumentedEndpoint[] = [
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
      path: "/api/v1/resellers",
      scope: "resellers.manage",
      summaryKey: "apiDocs.endpoints.resellersList",
      response: [
        {
          id: 2,
          admin_id: 2,
          username: "reseller_1",
          is_active: true,
          speed_limit_kbps: 20000,
          allow_tiered_speed: true,
          tiered_speed: SAMPLE_ADMIN_TIERED_SPEED,
          allowed_protocols: ["openvpn", "wireguard"],
          allowed_node_ids: [1],
        },
      ],
    },
    {
      method: "POST",
      path: "/api/v1/resellers",
      scope: "resellers.manage",
      summaryKey: "apiDocs.endpoints.resellersCreate",
      status: 201,
      body: {
        username: "reseller_1",
        password: "StrongPassword123!",
        max_users: 100,
        speed_limit_kbps: 20000,
        allow_tiered_speed: true,
        tiered_speed: SAMPLE_ADMIN_TIERED_SPEED,
        allowed_protocols: ["openvpn", "wireguard"],
        allowed_node_ids: [1],
        panel_port: 9443,
        sub_port: 9444,
      },
      response: {
        id: 2,
        admin_id: 2,
        username: "reseller_1",
        is_active: true,
        speed_limit_kbps: 20000,
        allow_tiered_speed: true,
        tiered_speed: SAMPLE_ADMIN_TIERED_SPEED,
      },
    },
    {
      method: "PATCH",
      path: "/api/v1/resellers/{reseller_id}",
      scope: "resellers.manage",
      summaryKey: "apiDocs.endpoints.resellersUpdate",
      body: {
        speed_limit_kbps: 20000,
        allow_tiered_speed: true,
        tiered_speed: SAMPLE_ADMIN_TIERED_SPEED,
      },
      response: {
        id: 2,
        admin_id: 2,
        username: "reseller_1",
        allow_tiered_speed: true,
        tiered_speed: SAMPLE_ADMIN_TIERED_SPEED,
      },
    },
    {
      method: "DELETE",
      path: "/api/v1/resellers/{reseller_id}",
      scope: "resellers.manage",
      summaryKey: "apiDocs.endpoints.resellersDelete",
      status: 202,
      response: { job_id: "00000000-0000-4000-8000-000000000000", status: "completed", target_count: 0 },
    },
    {
      method: "GET",
      path: "/api/v1/settings/speed-tier-presets",
      scope: "settings.read",
      summaryKey: "apiDocs.endpoints.speedTierPresetsList",
      response: {
        items: [
          {
            id: 1,
            name: "Fair Usage 24h",
            mode: "gb",
            window: "24h",
            tiers: [
              { threshold: 20, speed_mbps: 10 },
              { threshold: 50, speed_mbps: 3 },
            ],
            linked_users_count: 0,
          },
        ],
      },
    },
    {
      method: "POST",
      path: "/api/v1/settings/speed-tier-presets",
      scope: "settings.write",
      summaryKey: "apiDocs.endpoints.speedTierPresetsCreate",
      status: 201,
      body: {
        name: "Fair Usage 24h",
        mode: "gb",
        window: "24h",
        tiers: [
          { threshold: 20, speed_mbps: 10 },
          { threshold: 50, speed_mbps: 3 },
        ],
      },
      response: {
        id: 1,
        name: "Fair Usage 24h",
        mode: "gb",
        window: "24h",
        tiers: [
          { threshold: 20, speed_mbps: 10 },
          { threshold: 50, speed_mbps: 3 },
        ],
        linked_users_count: 0,
      },
    },
    {
      method: "PUT",
      path: "/api/v1/settings/speed-tier-presets/{preset_id}",
      scope: "settings.write",
      summaryKey: "apiDocs.endpoints.speedTierPresetsUpdate",
      body: {
        name: "Fair Usage 24h",
        mode: "gb",
        window: "24h",
        tiers: [
          { threshold: 10, speed_mbps: 10 },
          { threshold: 30, speed_mbps: 2 },
        ],
      },
      response: {
        id: 1,
        name: "Fair Usage 24h",
        mode: "gb",
        window: "24h",
        tiers: [
          { threshold: 10, speed_mbps: 10 },
          { threshold: 30, speed_mbps: 2 },
        ],
        linked_users_count: 2,
      },
    },
    {
      method: "DELETE",
      path: "/api/v1/settings/speed-tier-presets/{preset_id}",
      scope: "settings.write",
      summaryKey: "apiDocs.endpoints.speedTierPresetsDelete",
      response: { deleted: true },
    },
  ];

  const tailEndpoints: DocumentedEndpoint[] = [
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
      path: "/api/v1/users/{user_id}/usage/reset",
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

  if (ctx.isReseller) {
    return [...resellerSelfEndpoints, ...sharedEndpoints, ...tailEndpoints];
  }
  return [...sharedEndpoints, ...adminOnlyEndpoints, ...tailEndpoints];
}

export const DOCUMENTED_ENDPOINTS: DocumentedEndpoint[] = getDocumentedEndpoints({ isReseller: false });

export const API_KEY_HEADER = "X-API-Key";
export const API_KEY_PLACEHOLDER = "YOUR_KEY";
export const DEFAULT_RATE_LIMIT_PER_MINUTE = 120;
