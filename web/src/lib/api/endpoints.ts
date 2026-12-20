import { apiFetch, apiFetchBlob, apiFetchWithTotal, apiText, ApiError, responseError } from "@/lib/api/client";
import { readCsrfToken } from "@/lib/auth/session";
import { GO_BACKEND, type GoNode } from "@/lib/go-capabilities";
import { BULK_API_TIMEOUT_MS, PANEL_BACKUP_DOWNLOAD_TIMEOUT_MS, PANEL_BACKUP_EXPORT_TIMEOUT_MS, PANEL_SSL_TIMEOUT_MS, PROTOCOL_SETTINGS_TIMEOUT_MS } from "@/lib/api/timeout";
import type {
  ResellerDeleteJobStarted,
  ResellerDeleteJobStatus,
  ResellerListItem,
  ResellerSelfRead,
  ResellerOverviewAlerts,
  TrafficPeriodPoint,
  AdminSession,
  AnyConnectConfigExport,
  AuditLogEntry,
  AuthStatusResponse,
  AuthMeResponse,
  AuthTokenResponse,
  MfaSetupResponse,
  MfaEnableResponse,
  MfaStatusResponse,
  CursorPage,
  HostStatus,
  L2tpConfigExport,
  ServiceJournalResponse,
  Node,
  NodeCreatePayload,
  NodeProtocolJournal,
  NodeProtocolStatusSnapshot,
  NodeUpdatePayload,
  NodeDecommissionPayload,
  NodeMaintainPayload,
  NodeSshIdentity,
  NodeProvisionPayload,
  NodeProvisionProtocol,
  NodeProvisionStarted,
  NodeProvisionStatus,
  NodeJobSummary,
  NodeSessionStats,
  OpenVpnConfigExport,
  PanelEventEntry,
  PanelEventSummary,
  PanelBackupCreateResult,
  PanelBackupItem,
  PanelBackupJobStarted,
  PanelBackupJobStatus,
  PanelPatchResult,
  PanelSettingsPublic,
  PanelSettingsRead,
  SubscriptionSettingsPublic,
  PanelSslSettingsRead,
  SslSurfaceId,
  AdminThemePublic,
  AdminThemeUpdate,
  SubscriptionAppearanceAdminRead,
  SubscriptionAppearanceResellerRead,
  SubscriptionAppLinks,
  SubscriptionAppVisibility,
  SubscriptionBrandPublic,
  ProtocolId,
  ProtocolTrafficBreakdown,
  ProtocolListResponse,
  ProtocolSettingsRead,
  ProtocolSettingsUpdateResult,
  PskRotationProgress,
  ServiceRestartResult,
  SubscriptionPortalRead,
  TelegramSettings,
  TrafficAnalytics,
  TrafficSummary,
  User,
  ApiKeyCreated,
  ApiKeyListResponse,
  SpeedTierPreset,
  TieredSpeedConfig,
  SpeedTierPresetInput,
  ApiKeyRead,
  UserCreatePayload,
  BulkUserActionPayload,
  BulkUserActionJobStarted,
  BulkUserActionJobStatus,
  BulkUserCreatePayload,
  BulkUserCreateResult,
  BulkScopeIdsResult,
  BulkUserScope,
  SavedBulkTemplate,
  SavedBulkTemplateCreatePayload,
  UserSubscriptionLink,
  UserTrafficReport,
  UserUpdatePayload,
  UserNodeResyncResult,
  WireGuardConfigExport,
} from "@/types/api";

function goNodeToPlacement(node: GoNode): Node {
  return { id: node.id, name: node.name, display_name: node.name, is_panel_host: node.is_main,
    region: "", public_endpoint: "", agent_endpoint: "", status: "unknown", hmac_key_id: "",
    last_heartbeat_at: null, created_at: "", updated_at: "" };
}

export const usersApi = {
  list(params?: {
    limit?: number;
    cursor?: number;
    offset?: number;
    username?: string;
    status?: string;
    protocol?: string;
    online?: boolean;
    reseller_id?: number;
  }) {
    const search = new URLSearchParams();
    if (params?.limit) search.set("limit", String(params.limit));
    if (params?.offset != null && params.offset > 0) search.set("offset", String(params.offset));
    else if (params?.cursor) search.set("cursor", String(params.cursor));
    if (params?.username?.trim()) search.set("username", params.username.trim());
    if (params?.status && params.status !== "all") search.set("status", params.status);
    if (params?.protocol && params.protocol !== "all") search.set("protocol", params.protocol);
    if (params?.online === true) search.set("online", "true");
    if (params?.online === false) search.set("online", "false");
    if (params?.reseller_id != null && params.reseller_id > 0) {
      search.set("reseller_id", String(params.reseller_id));
    }
    const qs = search.toString();
    return apiFetch<CursorPage<User>>(`/users${qs ? `?${qs}` : ""}`);
  },

  get(userId: number) {
    return apiFetch<User>(`/users/${userId}`);
  },

  async listAll(): Promise<User[]> {
    const items: User[] = [];
    let cursor: number | undefined;
    for (;;) {
      const page = await usersApi.list({ limit: 500, cursor });
      items.push(...page.items);
      if (!page.next_cursor) break;
      cursor = page.next_cursor;
    }
    return items;
  },

  create(payload: UserCreatePayload, resellerId?: number) {
    const query =
      resellerId != null && resellerId > 0 ? `?reseller_id=${resellerId}` : "";
    return apiFetch<User>(`/users${query}`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  update(userId: number, payload: UserUpdatePayload, timeoutMs?: number) {
    return apiFetch<User>(
      `/users/${userId}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
      timeoutMs,
    );
  },

  delete(userId: number) {
    return apiFetch<User>(`/users/${userId}`, { method: "DELETE" });
  },

  listNodes(userId: number) {
    if (GO_BACKEND) return apiFetch<GoNode[]>(`/users/${userId}/nodes`).then((nodes) => nodes.map(goNodeToPlacement));
    return apiFetch<Node[]>(`/users/${userId}/nodes`);
  },

  resyncNode(userId: number, nodeId: number) {
    return apiFetch<UserNodeResyncResult>(`/users/${userId}/nodes/${nodeId}/resync`, {
      method: "POST",
    });
  },

  exportOpenVpn(userId: number, nodeId: number, transport?: "udp" | "tcp") {
    const t = transport ? `&transport=${transport}` : "";
    return apiFetch<OpenVpnConfigExport>(
      `/users/${userId}/openvpn/config?node_id=${nodeId}${t}`,
    );
  },

  openvpnExpiringCertificates() {
    return apiFetch<{
      renew_within_days: number;
      certificate_days: number;
      expiring: Array<{ username: string; days_remaining: number }>;
    }>("/users/openvpn/certificates/expiring");
  },

  exportWireGuard(userId: number, nodeId: number) {
    return apiFetch<WireGuardConfigExport>(
      `/users/${userId}/wireguard/config?node_id=${nodeId}`,
    );
  },

  exportAnyConnect(userId: number, nodeId: number) {
    return apiFetch<AnyConnectConfigExport>(
      `/users/${userId}/anyconnect/export?node_id=${nodeId}`,
    );
  },

  exportL2tp(userId: number, nodeId: number) {
    return apiFetch<L2tpConfigExport>(
      `/users/${userId}/l2tp/export?node_id=${nodeId}`,
    );
  },

  subscriptionLink(userId: number) {
    return apiFetch<UserSubscriptionLink>(`/users/${userId}/subscription`);
  },

  regenerateSubscription(userId: number) {
    return apiFetch<UserSubscriptionLink>(`/users/${userId}/subscription/regenerate`, {
      method: "POST",
    });
  },

  bulkCreate(payload: BulkUserCreatePayload, resellerId?: number) {
    const query =
      resellerId != null && resellerId > 0 ? `?reseller_id=${resellerId}` : "";
    return apiFetch<BulkUserCreateResult>(
      `/users/bulk/create${query}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      BULK_API_TIMEOUT_MS,
    );
  },

  bulkAction(payload: BulkUserActionPayload, resellerId?: number) {
    const query =
      resellerId != null && resellerId > 0 ? `?reseller_id=${resellerId}` : "";
    return apiFetch<BulkUserActionJobStarted>(`/users/bulk/action${query}`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  bulkActionJobStatus(jobId: string) {
    return apiFetch<BulkUserActionJobStatus>(
      `/users/bulk/action/${encodeURIComponent(jobId)}`,
    );
  },

  bulkScopeIds(scope: BulkUserScope, resellerId?: number) {
    const search = new URLSearchParams({ scope });
    if (resellerId != null && resellerId > 0) {
      search.set("reseller_id", String(resellerId));
    }
    return apiFetch<BulkScopeIdsResult>(`/users/bulk/scope-ids?${search.toString()}`);
  },

  listBulkTemplates() {
    return apiFetch<SavedBulkTemplate[]>("/users/bulk/templates");
  },

  createBulkTemplate(payload: SavedBulkTemplateCreatePayload) {
    return apiFetch<SavedBulkTemplate>("/users/bulk/templates", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  deleteBulkTemplate(templateId: number) {
    return apiFetch<void>(`/users/bulk/templates/${templateId}`, {
      method: "DELETE",
    });
  },
};

export const nodesApi = {
  sshIdentity(payload: {host: string; port: number}) {
    return apiFetch<NodeSshIdentity>("/nodes/provision/ssh-identity", {
      method: "POST", body: JSON.stringify(payload),
    }, 30000);
  },
  list(params?: { assignable?: boolean }) {
    const qs = params?.assignable ? "?assignable=true" : "";
    return apiFetch<Node[]>(`/nodes${qs}`);
  },

  get(nodeId: number) {
    return apiFetch<Node>(`/nodes/${nodeId}`);
  },

  update(nodeId: number, payload: NodeUpdatePayload) {
    return apiFetch<Node>(`/nodes/${nodeId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  create(payload: NodeCreatePayload) {
    return apiFetch<Node>("/nodes", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  remove(nodeId: number) {
    return apiFetch<void>(`/nodes/${nodeId}`, { method: "DELETE" });
  },

  provision(payload: NodeProvisionPayload) {
    return apiFetch<NodeProvisionStarted>("/nodes/provision", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  provisionStatus(jobId: string) {
    return apiFetch<NodeProvisionStatus>(`/nodes/provision/${jobId}`);
  },

  listProvisionJobs() {
    return apiFetch<NodeJobSummary[]>("/nodes/provision");
  },

  cancelProvisionJob(jobId: string) {
    return apiFetch<NodeJobSummary>(`/nodes/provision/${jobId}/cancel`, {
      method: "POST",
    });
  },

  decommission(nodeId: number, payload: NodeDecommissionPayload) {
    return apiFetch<NodeProvisionStarted>(`/nodes/${nodeId}/decommission`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  reconnect(nodeId: number, payload: NodeMaintainPayload) {
    return apiFetch<NodeProvisionStarted>(`/nodes/${nodeId}/reconnect`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateAgent(nodeId: number, payload: NodeMaintainPayload) {
    return apiFetch<NodeProvisionStarted>(`/nodes/${nodeId}/update-agent`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  manual(payload: {
    name: string;
    region: string;
    address: string;
    panel_api_address: string;
    protocols: NodeProvisionProtocol[];
    openvpn_port?: number;
    openvpn_tcp_port?: number;
    openvpn_transport?: "tcp" | "udp" | "both";
    wireguard_port?: number;
    anyconnect_port?: number;
    anyconnect_port_udp?: number;
  }) {
    return apiFetch<{ node_id: number; token: string; command: string }>("/nodes/manual", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  syncUsers(nodeId: number) {
    return apiFetch<{ node_id: number; users: number }>(`/nodes/${nodeId}/sync-users`, {
      method: "POST",
    });
  },

  protocolJournal(nodeId: number, protocol: string, lines = 80) {
    return apiFetch<NodeProtocolJournal>(
      `/nodes/${nodeId}/protocols/${protocol}/journal?lines=${lines}`,
    );
  },

  protocolStatus(nodeId: number) {
    return apiFetch<NodeProtocolStatusSnapshot>(`/nodes/${nodeId}/protocols/status`);
  },

  protocolSettingsList(nodeId: number) {
    return apiFetch<ProtocolListResponse>(`/nodes/${nodeId}/protocol-settings`);
  },

  protocolSettings(nodeId: number, id: ProtocolId, options?: { statusOnly?: boolean; timeoutMs?: number }) {
    const query = options?.statusOnly ? "?status_only=true" : "";
    return apiFetch<ProtocolSettingsRead>(`/nodes/${nodeId}/protocol-settings/${id}${query}`, undefined, options?.timeoutMs);
  },

  updateProtocolQuick(
    nodeId: number,
    id: ProtocolId,
    payload: {
      port?: number;
      port_tcp?: number;
      port_udp?: number;
      transport?: "udp" | "tcp" | "both";
      ipsec_psk?: string;
      restart?: boolean;
    },
    timeoutMs?: number,
  ) {
    return apiFetch<ProtocolSettingsUpdateResult>(
      `/nodes/${nodeId}/protocol-settings/${id}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
      timeoutMs ?? PROTOCOL_SETTINGS_TIMEOUT_MS,
    );
  },

  saveProtocolConfig(
    nodeId: number,
    id: ProtocolId,
    payload: { content: string; secondary_content?: string; restart?: boolean },
    timeoutMs?: number,
  ) {
    return apiFetch<ProtocolSettingsUpdateResult>(
      `/nodes/${nodeId}/protocol-settings/${id}/config`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
      timeoutMs ?? PROTOCOL_SETTINGS_TIMEOUT_MS,
    );
  },

  restartProtocol(nodeId: number, id: ProtocolId, timeoutMs?: number) {
    return apiFetch<ProtocolSettingsUpdateResult>(
      `/nodes/${nodeId}/protocol-settings/${id}/restart`,
      { method: "POST" },
      timeoutMs ?? PROTOCOL_SETTINGS_TIMEOUT_MS,
    );
  },

  events(nodeId: number, params?: { limit?: number; source?: string }) {
    const search = new URLSearchParams();
    if (params?.limit) search.set("limit", String(params.limit));
    if (params?.source) search.set("source", params.source);
    const qs = search.toString();
    return apiFetch<CursorPage<PanelEventEntry>>(
      `/nodes/${nodeId}/events${qs ? `?${qs}` : ""}`,
    );
  },
};

type SessionListParams = {
  user_id?: number;
  username?: string;
  protocol?: string;
  node_id?: number;
  active_only?: boolean;
  limit?: number;
  offset?: number;
};

function sessionListQuery(params?: SessionListParams): string {
  const search = new URLSearchParams();
  if (params?.user_id) search.set("user_id", String(params.user_id));
  if (params?.username?.trim()) search.set("username", params.username.trim());
  if (params?.protocol) search.set("protocol", params.protocol);
  if (params?.node_id) search.set("node_id", String(params.node_id));
  if (params?.active_only) search.set("active_only", "true");
  if (params?.limit) search.set("limit", String(params.limit));
  if (params?.offset) search.set("offset", String(params.offset));
  const qs = search.toString();
  return qs ? `?${qs}` : "";
}

export const sessionsApi = {
  list(params?: SessionListParams) {
    return apiFetch<AdminSession[]>(`/sessions${sessionListQuery(params)}`);
  },

  listPage(params?: SessionListParams) {
    return apiFetchWithTotal<AdminSession[]>(`/sessions${sessionListQuery(params)}`);
  },

  statsByNode() {
    return apiFetch<NodeSessionStats[]>("/sessions/stats-by-node").catch(async () => {
      const sessions = await apiFetch<AdminSession[]>("/sessions?active_only=true&limit=50");
      const grouped = new Map<number, NodeSessionStats>();
      for (const s of sessions) {
        const cur =
          grouped.get(s.node_id) ??
          { node_id: s.node_id, session_count: 0, bytes_up: 0, bytes_down: 0, bytes_total: 0 };
        cur.session_count += 1;
        cur.bytes_up += s.bytes_up ?? 0;
        cur.bytes_down += s.bytes_down ?? 0;
        cur.bytes_total = cur.bytes_up + cur.bytes_down;
        grouped.set(s.node_id, cur);
      }
      return [...grouped.values()];
    });
  },

  onlineUserIds(ids?: readonly number[]) {
    const query = ids && ids.length ? `?ids=${ids.join(",")}` : "";
    return apiFetch<number[]>(`/sessions/online-user-ids${query}`).catch(async () => {
      const sessions = await apiFetch<AdminSession[]>(
        "/sessions?active_only=true&limit=50",
      );
      const found = [...new Set(sessions.map((s) => s.user_id))];
      if (!ids?.length) return found;
      const want = new Set(ids);
      return found.filter((id) => want.has(id));
    });
  },

  onlineCounts() {
    const request = apiFetch<Record<string, number>>("/sessions/online-counts");
    if (GO_BACKEND) return request;
    return request.catch(async () => {
      const sessions = await apiFetch<AdminSession[]>(
        "/sessions?active_only=true&limit=50",
      );
      const counts: Record<string, number> = {};
      for (const session of sessions) {
        const key = String(session.user_id);
        counts[key] = (counts[key] ?? 0) + 1;
      }
      return counts;
    });
  },

  disconnect(
    sessionId: string,
    params?: { user_id?: number; protocol?: string; node_id?: number },
  ) {
    return apiFetch<{ accepted: boolean; pending?: boolean; session_id: string; message: string }>(
      "/sessions/disconnect",
      {
        method: "POST",
        body: JSON.stringify({
          session_id: sessionId,
          ...(params?.user_id != null ? { user_id: params.user_id } : {}),
          ...(params?.protocol ? { protocol: params.protocol } : {}),
          ...(params?.node_id != null ? { node_id: params.node_id } : {}),
        }),
      },
    );
  },
};

export const trafficApi = {
  resellerProtocols() {
    return apiFetch<{ by_protocol: ProtocolTrafficBreakdown[] }>("/traffic/reseller-protocols");
  },

  resellerSeries() {
    return apiFetch<{ series: TrafficPeriodPoint[] }>("/traffic/reseller-series");
  },

  resellerAlerts() {
    return apiFetch<ResellerOverviewAlerts>("/traffic/reseller-alerts");
  },


  summary() {
    return apiFetch<TrafficSummary>("/traffic/summary");
  },

  analytics(range: "daily" | "weekly" | "monthly" = "daily") {
    return apiFetch<TrafficAnalytics>(`/traffic/analytics?range=${range}`);
  },

  userReport(userId: number) {
    return apiFetch<UserTrafficReport>(`/traffic/users/${userId}`);
  },

  resetUser(userId: number) {
    return apiFetch<void>(`/traffic/users/${userId}/reset`, { method: "POST" });
  },
};

export const auditApi = {
  list(params?: {
    limit?: number;
    cursor?: number;
    action?: string;
    actor?: number;
    target_type?: string;
    target_id?: string;
    from?: string;
    to?: string;
  }) {
    const search = new URLSearchParams();
    if (params?.limit) search.set("limit", String(params.limit));
    if (params?.cursor) search.set("cursor", String(params.cursor));
    if (params?.action) search.set("action", params.action);
    if (params?.actor) search.set("actor", String(params.actor));
    if (params?.target_type) search.set("target_type", params.target_type);
    if (params?.target_id) search.set("target_id", params.target_id);
    if (params?.from) search.set("from", params.from);
    if (params?.to) search.set("to", params.to);
    const qs = search.toString();
    return apiFetch<CursorPage<AuditLogEntry>>(`/audit-logs${qs ? `?${qs}` : ""}`);
  },

  purge(payload?: { older_than_days?: number }) {
    return apiFetch<{ deleted: number; target: string }>("/audit-logs/purge", {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    });
  },
};

export const eventsApi = {
  summary(hours = 168) {
    return apiFetch<PanelEventSummary>(`/panel-events/summary?hours=${hours}`);
  },

  list(params?: {
    limit?: number;
    cursor?: number;
    severity?: string;
    source?: string;
    q?: string;
    from?: string;
    to?: string;
  }) {
    const search = new URLSearchParams();
    if (params?.limit) search.set("limit", String(params.limit));
    if (params?.cursor) search.set("cursor", String(params.cursor));
    if (params?.severity) search.set("severity", params.severity);
    if (params?.source) search.set("source", params.source);
    if (params?.q) search.set("q", params.q);
    if (params?.from) search.set("from", params.from);
    if (params?.to) search.set("to", params.to);
    const qs = search.toString();
    return apiFetch<CursorPage<PanelEventEntry>>(`/panel-events${qs ? `?${qs}` : ""}`);
  },

  purge(payload?: { severity?: string; older_than_days?: number }) {
    return apiFetch<{ deleted: number; target: string }>("/panel-events/purge", {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    });
  },
};

export const systemApi = {
  hostStatus(options?: { fresh?: boolean }) {
    const q = options?.fresh ? "?fresh=true" : "";
    return apiFetch<HostStatus>(`/system/host${q}`);
  },

  serviceJournal(serviceId: string, lines = 200) {
    return apiFetch<ServiceJournalResponse>(
      `/system/services/${encodeURIComponent(serviceId)}/journal?lines=${lines}`,
    );
  },

  restartService(serviceId: string, timeoutMs?: number) {
    return apiFetch<ServiceRestartResult>(
      `/system/services/${serviceId}/restart`,
      { method: "POST" },
      timeoutMs,
    );
  },

  async uploadPanelPatch(file: File, currentPassword: string) {
    const form = new FormData();
    form.append("bundle", file);
    form.append("current_password", currentPassword);
    const headers = new Headers();
    const csrf = readCsrfToken();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
    const response = await fetch("/api/v1/system/panel/patch/upload", {
      method: "POST",
      headers,
      credentials: "include",
      body: form,
    });
    if (!response.ok) {
      throw await responseError(response);
    }
    return (await response.json()) as { bytes: number; filename: string };
  },

  applyPanelPatch(currentPassword: string) {
    return apiFetch<PanelPatchResult>("/system/panel/patch/apply", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword }),
    });
  },

  async exportBackup() {
    const blob = await apiFetchBlob(
      "/system/backups/export",
      { method: "POST" },
      PANEL_BACKUP_EXPORT_TIMEOUT_MS,
    );
    if (!blob.size) {
      throw new ApiError(apiText("errors.backupEmpty"), 502);
    }
    const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `apadana-panel-backup-${stamp}.tar.gz`;
    link.click();
    URL.revokeObjectURL(url);
  },

  async createBackup(onProgress?: (label: string) => void) {
    const started = await apiFetch<PanelBackupJobStarted>("/system/backups/create", {
      method: "POST",
    });
    const { waitForPanelBackupCreateJob } = await import("@/lib/panel-backup-jobs");
    return waitForPanelBackupCreateJob(
      started.job_id,
      (jobId) => systemApi.backupJobStatus(jobId),
      (progress) => onProgress?.(progress.label),
    );
  },

  async downloadBackupById(backupId: string) {
    const blob = await apiFetchBlob(
      `/system/backups/${encodeURIComponent(backupId)}/download`,
      { method: "GET" },
      PANEL_BACKUP_DOWNLOAD_TIMEOUT_MS,
    );
    if (!blob.size) {
      throw new ApiError(apiText("errors.backupEmpty"), 502);
    }
    return blob;
  },

  listBackups() {
    return apiFetch<PanelBackupItem[]>("/system/backups");
  },

  async restoreFromId(
    backupId: string,
    onRestoreProgress?: (label: string) => void,
    connectHint?: Pick<PanelBackupCreateResult, "ui_port" | "path_prefix">,
  ) {
    const started = await apiFetch<PanelBackupJobStarted>("/system/backups/restore", {
      method: "POST",
      body: JSON.stringify({ backup_id: backupId }),
    });
    const { waitForPanelBackupRestoreJob } = await import("@/lib/panel-backup-jobs");
    return waitForPanelBackupRestoreJob(
      started.job_id,
      (jobId) => systemApi.backupJobStatus(jobId),
      (progress) => onRestoreProgress?.(progress.label),
      { ...connectHint, operation_id: started.operation_id },
    );
  },

  async restoreFromFile(
    file: File,
    onRestoreProgress?: (label: string) => void,
  ) {
    const body = new FormData();
    body.append("file", file);
    const uploaded = await apiFetch<PanelBackupCreateResult>("/system/backups/upload", {
      method: "POST",
      body,
    }, 300_000);
    return systemApi.restoreFromId(uploaded.id, onRestoreProgress, uploaded);
  },

  backupJobStatus(jobId: string) {
    return apiFetch<PanelBackupJobStatus>(
      `/system/backups/jobs/${encodeURIComponent(jobId)}`,
    );
  },
};

export const settingsApi = {
  panelPublic() {
    return apiFetch<PanelSettingsPublic>("/settings/panel/public");
  },

  updateTheme(payload: AdminThemeUpdate) {
    return apiFetch<AdminThemePublic>("/settings/panel/theme", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  resetTheme() {
    return apiFetch<AdminThemePublic>("/settings/panel/theme/reset", { method: "POST" });
  },

  panel() {
    return apiFetch<PanelSettingsRead>("/settings/panel");
  },

  updatePanelPath(payload: { path_prefix: string }, timeoutMs?: number) {
    return apiFetch<PanelSettingsRead>(
      "/settings/panel",
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
      timeoutMs,
    );
  },

  updateDefaultLocale(payload: { default_locale: "fa" | "en" }) {
    return apiFetch<PanelSettingsRead>("/settings/panel/locale", {
      method: "PATCH",
      body: JSON.stringify({ locale: payload.default_locale }),
    });
  },

  updateDisplayTime(payload: {
    display_calendar: "jalali" | "gregorian";
    display_timezone: "asia_tehran" | "utc";
  }) {
    return apiFetch<PanelSettingsRead>("/settings/panel/display-time", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  updateServerAddress(payload: { server_address: string }) {
    return apiFetch<PanelSettingsRead>("/settings/panel/server-address", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  updatePanelPort(payload: { ui_port: number }, timeoutMs?: number) {
    return apiFetch<PanelSettingsRead>(
      "/settings/panel/port",
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
      timeoutMs,
    );
  },

  updateSubscriptionSettings(
    payload: {
      subscription_ui_port?: number;
      subscription_path_prefix?: string;
      subscription_server_address?: string;
    },
    timeoutMs?: number,
  ) {
    return apiFetch<PanelSettingsRead>(
      "/settings/panel/subscription",
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
      timeoutMs,
    );
  },

  updateSubscriptionPort(payload: { subscription_ui_port: number }, timeoutMs?: number) {
    return apiFetch<PanelSettingsRead>(
      "/settings/panel/subscription/port",
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
      timeoutMs,
    );
  },

  updateSubscriptionPath(payload: { subscription_path_prefix: string }) {
    return apiFetch<PanelSettingsRead>("/settings/panel/subscription/path", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  subscriptionSettingsPublic() {
    return apiFetch<SubscriptionSettingsPublic>("/settings/panel/subscription/public");
  },

  subAppearance() {
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance");
  },

  setSubInherit(inherit: boolean) {
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance/inherit", {
      method: "PUT",
      body: JSON.stringify({ inherit }),
    });
  },

  updateSubTheme(payload: AdminThemeUpdate) {
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance/theme", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  resetSubTheme() {
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance/theme/reset", {
      method: "POST",
    });
  },

  updateSubBrand(payload: SubscriptionBrandPublic) {
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance/brand", {
      method: "PUT",
      body: JSON.stringify({
        name: payload.name,
        welcome_text: payload.welcome_text,
        support_contact: payload.support_contact,
        channel_url: payload.channel_url,
      }),
    });
  },

  uploadSubLogo(blob: Blob) {
    const body = new FormData();
    body.append("file", blob, "logo.png");
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance/brand/logo", {
      method: "POST",
      body,
    });
  },

  deleteSubLogo() {
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance/brand/logo", {
      method: "DELETE",
    });
  },

  subLogoBlob() {
    return apiFetchBlob("/settings/panel/sub-appearance/brand/logo");
  },

  updateSubApps(payload: SubscriptionAppLinks) {
    return apiFetch<SubscriptionAppearanceAdminRead>("/settings/panel/sub-appearance/apps", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  ssl() {
    return apiFetch<PanelSslSettingsRead>("/settings/panel/ssl");
  },

  issueSsl(payload: {
    hostname: string;
    surface: string;
    reseller_id?: number;
    mode: "auto" | "manual";
    acme_email?: string;
    certificate_path?: string;
    private_key_path?: string;
  }) {
    return apiFetch<PanelSslSettingsRead>(
      "/settings/panel/ssl",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      PANEL_SSL_TIMEOUT_MS,
    );
  },

  applySsl(
    surface: SslSurfaceId | string,
    payload: {
      hostname: string;
      mode: "auto" | "manual";
      acme_email?: string;
      certificate_path?: string;
      private_key_path?: string;
    },
    resellerId?: number,
  ) {
    const query = resellerId ? `?reseller_id=${resellerId}` : "";
    return apiFetch<PanelSslSettingsRead>(
      `/settings/panel/ssl/${surface}${query}`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
      PANEL_SSL_TIMEOUT_MS,
    );
  },

  disableSsl(surface: SslSurfaceId | string, resellerId?: number) {
    const query = resellerId ? `?reseller_id=${resellerId}` : "";
    return apiFetch<PanelSslSettingsRead>(`/settings/panel/ssl/${surface}${query}`, {
      method: "DELETE",
    }, PANEL_SSL_TIMEOUT_MS);
  },

  disableSslBinding(bindingId: number) {
    return apiFetch<PanelSslSettingsRead>(`/settings/panel/ssl/bindings/${bindingId}`, {
      method: "DELETE",
    }, PANEL_SSL_TIMEOUT_MS);
  },

  setSslPrimary(bindingId: number) {
    return apiFetch<PanelSslSettingsRead>(`/settings/panel/ssl/bindings/${bindingId}/primary`, {
      method: "POST",
    }, PANEL_SSL_TIMEOUT_MS);
  },

  telegram() {
    return apiFetch<TelegramSettings>("/settings/panel/telegram");
  },

  updateTelegram(payload: {
    enabled?: boolean;
    chat_id?: string;
    notify_node_offline?: boolean;
    notify_user_expired?: boolean;
    notify_login?: boolean;
    notify_system?: boolean;
    backup_enabled?: boolean;
    backup_interval_minutes?: number;
    bot_token?: string;
  }) {
    return apiFetch<TelegramSettings>("/settings/panel/telegram", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  testTelegram() {
    return apiFetch<void>("/settings/panel/telegram/test", { method: "POST" });
  },

  pskRotation(id = "current") {
    return apiFetch<PskRotationProgress | null>(
      `/settings/protocols/l2tp/rotations/${encodeURIComponent(id)}`,
    );
  },

  protocols() {
    return apiFetch<ProtocolListResponse>("/settings/protocols");
  },

  protocol(id: ProtocolId, options?: { statusOnly?: boolean; timeoutMs?: number }) {
    const query = options?.statusOnly ? "?status_only=true" : "";
    return apiFetch<ProtocolSettingsRead>(`/settings/protocols/${id}${query}`, undefined, options?.timeoutMs);
  },

  updateProtocolQuick(
    id: ProtocolId,
    payload: {
      port?: number;
      port_tcp?: number;
      port_udp?: number;
      transport?: "udp" | "tcp" | "both";
      ipsec_psk?: string;
      config_name?: string;
      restart?: boolean;
    },
    timeoutMs?: number,
  ) {
    return apiFetch<ProtocolSettingsUpdateResult>(
      `/settings/protocols/${id}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
      timeoutMs ?? PROTOCOL_SETTINGS_TIMEOUT_MS,
    );
  },

  saveProtocolConfig(
    id: ProtocolId,
    payload: { content: string; secondary_content?: string; restart?: boolean },
    timeoutMs?: number,
  ) {
    return apiFetch<ProtocolSettingsUpdateResult>(
      `/settings/protocols/${id}/config`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
      timeoutMs ?? PROTOCOL_SETTINGS_TIMEOUT_MS,
    );
  },
};

function subPath(token: string, suffix = ""): string {
  const encoded = encodeURIComponent(token);
  return `/sub/${encoded}${suffix}`;
}

export const subscriptionPublicApi = {
  portal(token: string) {
    return apiFetch<SubscriptionPortalRead>(subPath(token));
  },

  exportOpenVpn(token: string, nodeId?: number, transport?: "udp" | "tcp") {
    const params = new URLSearchParams();
    if (nodeId != null) params.set("node_id", String(nodeId));
    if (transport) params.set("transport", transport);
    const q = params.toString() ? `?${params.toString()}` : "";
    return apiFetch<OpenVpnConfigExport>(`${subPath(token)}/openvpn${q}`);
  },

  exportWireGuard(token: string, nodeId?: number) {
    const qs = nodeId ? `?node_id=${nodeId}` : "";
    return apiFetch<WireGuardConfigExport>(`${subPath(token)}/wireguard${qs}`);
  },

  exportAnyConnect(token: string, nodeId?: number) {
    const qs = nodeId ? `?node_id=${nodeId}` : "";
    return apiFetch<AnyConnectConfigExport>(`${subPath(token)}/anyconnect${qs}`);
  },

  exportL2tp(token: string, nodeId?: number) {
    const qs = nodeId ? `?node_id=${nodeId}` : "";
    return apiFetch<L2tpConfigExport>(`${subPath(token)}/l2tp${qs}`);
  },
};

export const authApi = {
  status() {
    return apiFetch<AuthStatusResponse>("/auth/status");
  },

  setup(payload: { username: string; password: string; token: string }) {
    return apiFetch<AuthTokenResponse>("/auth/setup", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  login(payload: { username: string; password: string; totp_code?: string }) {
    return apiFetch<AuthTokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  logout() {
    return apiFetch<void>("/auth/logout", { method: "POST" });
  },

  me() {
    return apiFetch<AuthMeResponse>("/auth/me");
  },

  mfaStatus() {
    return apiFetch<MfaStatusResponse>("/auth/mfa/status");
  },

  mfaSetup() {
    return apiFetch<MfaSetupResponse>("/auth/mfa/setup", { method: "POST" });
  },

  mfaEnable(payload: { current_password: string; code: string }) {
    return apiFetch<MfaEnableResponse>("/auth/mfa/enable", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  mfaDisable(payload: { current_password: string; code: string }) {
    return apiFetch<void>("/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateMe(payload: {
    current_password: string;
    username: string;
    new_password: string;
  }) {
    return apiFetch<AuthTokenResponse>("/auth/me", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
};

export const resellersApi = {
  list() {
    return apiFetch<ResellerListItem[]>("/resellers");
  },

  httpsStatus() {
    return apiFetch<{ panel_https_locked: boolean }>("/resellers/https-status");
  },

  me() {
    return apiFetch<ResellerSelfRead>("/resellers/me");
  },

  meNodes() {
    return apiFetch<Node[]>("/resellers/me/nodes");
  },

  panelAppearance() {
    return apiFetch<AdminThemePublic>("/resellers/me/panel-appearance");
  },

  updatePanelTheme(payload: AdminThemeUpdate) {
    return apiFetch<AdminThemePublic>("/resellers/me/panel-appearance/theme", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  resetPanelTheme() {
    return apiFetch<AdminThemePublic>("/resellers/me/panel-appearance/theme/reset", {
      method: "POST",
    });
  },

  subAppearance() {
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance");
  },

  updateSubAppVisibility(payload: SubscriptionAppVisibility) {
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance/app-visibility", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  setSubInherit(inherit: boolean) {
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance/inherit", {
      method: "PUT",
      body: JSON.stringify({ inherit }),
    });
  },

  updateSubTheme(payload: AdminThemeUpdate) {
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance/theme", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  resetSubTheme() {
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance/theme/reset", {
      method: "POST",
    });
  },

  updateSubBrand(payload: { name: string; welcome_text: string; support_contact: string; channel_url: string }) {
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance/brand", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  uploadSubLogo(blob: Blob) {
    const body = new FormData();
    body.append("file", blob, "logo.png");
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance/brand/logo", {
      method: "POST",
      body,
    });
  },

  deleteSubLogo() {
    return apiFetch<SubscriptionAppearanceResellerRead>("/resellers/me/sub-appearance/brand/logo", {
      method: "DELETE",
    });
  },

  subLogoBlob() {
    return apiFetchBlob("/resellers/me/sub-appearance/brand/logo");
  },

  create(payload: {
    username: string;
    password: string;
    max_users: number | null;
    traffic_pool_bytes?: number | null;
    cap_allocation?: boolean;
    expires_at?: string | null;
    speed_limit_kbps?: number | null;
    allow_tiered_speed?: boolean;
    tiered_speed?: TieredSpeedConfig | null;
    allowed_protocols: string[];
    allowed_node_ids?: number[];
    note?: string;
    panel_domain?: string;
    panel_path_prefix?: string;
    panel_port?: number | null;
    sub_domain?: string;
    sub_path_prefix?: string;
    sub_port?: number | null;
  }) {
    return apiFetch<ResellerListItem>("/resellers", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  update(
    adminId: number,
    payload: {
      max_users?: number | null;
      traffic_pool_bytes?: number | null;
      clear_traffic_pool?: boolean;
      cap_allocation?: boolean;
      expires_at?: string | null;
      clear_expires_at?: boolean;
      speed_limit_kbps?: number | null;
      clear_speed_limit?: boolean;
      allow_tiered_speed?: boolean;
      tiered_speed?: TieredSpeedConfig | null;
      allowed_protocols?: string[];
      allowed_node_ids?: number[];
      note?: string;
      is_active?: boolean;
      new_password?: string;
      panel_domain?: string;
      panel_path_prefix?: string;
      panel_port?: number | null;
      clear_panel_port?: boolean;
      sub_domain?: string;
      sub_path_prefix?: string;
      sub_port?: number | null;
      clear_sub_port?: boolean;
    },
  ) {
    return apiFetch<ResellerListItem>(`/resellers/${adminId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  delete(adminId: number) {
    return apiFetch<ResellerDeleteJobStarted>(`/resellers/${adminId}`, {
      method: "DELETE",
    });
  },

  deleteJob(jobId: string) {
    return apiFetch<ResellerDeleteJobStatus>(`/resellers/delete-jobs/${jobId}`);
  },

  resetTrafficPool(adminId: number) {
    return apiFetch<void>(`/resellers/${adminId}/reset-traffic-pool`, {
      method: "POST",
    });
  },
};

export const apiKeysApi = {
  list() {
    return apiFetch<ApiKeyListResponse>("/api-keys");
  },

  create(payload: { name: string; scopes: string[]; expires_in_days?: number | null }) {
    return apiFetch<ApiKeyCreated>("/api-keys", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  revoke(keyId: number) {
    return apiFetch<ApiKeyRead>(`/api-keys/${keyId}`, { method: "DELETE" });
  },

  rotate(keyId: number) {
    return apiFetch<ApiKeyCreated>(`/api-keys/${keyId}/rotate`, { method: "POST" });
  },
};

export const speedTierPresetsApi = {
  list() {
    return apiFetch<{ items: SpeedTierPreset[] }>("/settings/speed-tier-presets");
  },

  create(payload: SpeedTierPresetInput) {
    return apiFetch<SpeedTierPreset>("/settings/speed-tier-presets", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  update(id: number, payload: SpeedTierPresetInput) {
    return apiFetch<SpeedTierPreset>("/settings/speed-tier-presets/" + id, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  remove(id: number) {
    return apiFetch<{ deleted: boolean }>("/settings/speed-tier-presets/" + id, {
      method: "DELETE",
    });
  },
};
