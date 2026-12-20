export type ConnectionLimitMode = "strict" | "unlimited";

export interface AdminProfile {
  id: number;
  username: string;
  role: string;
  permissions?: string[];
  mfa_enabled?: boolean;
}

export interface AuthStatusResponse {
  setup_required: boolean;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  admin: AdminProfile;
  csrf_token?: string | null;
}

export interface AuthMeResponse extends AdminProfile {
  csrf_token: string;
}

export interface MfaStatusResponse {
  enabled: boolean;
}

export interface MfaSetupResponse {
  secret: string;
  provisioning_uri: string;
  qr_data_url: string;
}

export interface MfaEnableResponse {
  backup_codes: string[];
}

export interface User {
  id: number;
  username: string;
  note: string | null;
  tags: string[];
  openvpn_enabled: boolean;
  wireguard_enabled: boolean;
  anyconnect_enabled: boolean;
  l2tp_ipsec_enabled: boolean;
  data_limit_bytes: number | null;
  data_limit_mb: number | null;
  speed_limit_kbps: number | null;
  tiered_speed?: TieredSpeedState | null;
  max_connections: number | null;
  connection_limit_mode: ConnectionLimitMode;
  start_date: string | null;
  expiry_date: string | null;
  disabled_until: string | null;
  grace_until: string | null;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  usage_rx_bytes: number | null;
  usage_tx_bytes: number | null;
  usage_bytes: number | null;
  expiry_on_first_connect: boolean;
  expiry_duration_days: number | null;
  expiry_type?: "fixed" | "duration_days" | "first_connection" | "none";
  expiry_days?: number | null;
  node_sync_state?: string | null;
  node_sync_error?: string | null;
  reseller_id?: number | null;
  owner_override?: boolean;
}

export interface UserNodeResyncResult {
  user_id: number;
  node_id: number;
  queued: boolean;
  sync_state: string;
  last_error: string | null;
  message: string;
}

export interface UserCreatePayload {
  username: string;
  openvpn_password?: string;
  anyconnect_password?: string;
  l2tp_password?: string;
  l2tp_ipsec_psk?: string;
  note?: string | null;
  tags?: string[];
  openvpn_enabled?: boolean;
  wireguard_enabled?: boolean;
  anyconnect_enabled?: boolean;
  l2tp_ipsec_enabled?: boolean;
  data_limit_bytes?: number | null;
  data_limit_mb?: number | null;
  data_limit_gb?: number | null;
  speed_limit_kbps?: number | null;
  tiered_speed?: TieredSpeedConfig | null;
  max_connections?: number | null;
  expiry_date?: string | null;
  expiry_type?: "fixed" | "duration_days" | "first_connection" | "none";
  expiry_days?: number | null;
  is_active?: boolean;
  node_ids: number[];
}

export interface UserUpdatePayload {
  username?: string;
  openvpn_password?: string;
  anyconnect_password?: string;
  l2tp_password?: string;
  l2tp_ipsec_psk?: string;
  note?: string | null;
  tags?: string[];
  openvpn_enabled?: boolean;
  wireguard_enabled?: boolean;
  anyconnect_enabled?: boolean;
  l2tp_ipsec_enabled?: boolean;
  data_limit_bytes?: number | null;
  data_limit_mb?: number | null;
  data_limit_gb?: number | null;
  speed_limit_kbps?: number | null;
  tiered_speed?: TieredSpeedConfig | null;
  max_connections?: number | null;
  expiry_date?: string | null;
  expiry_type?: "fixed" | "duration_days" | "first_connection" | "none";
  expiry_days?: number | null;
  is_active?: boolean;
  node_ids?: number[];
}

export type BulkUserScope = "selected" | "expired" | "disabled" | "active" | "all";

export type BulkUserAction =
  | "enable"
  | "disable"
  | "delete"
  | "reset_traffic"
  | "extend_expiry_days"
  | "set_expiry_days"
  | "add_data_limit_gb"
  | "set_data_limit_gb"
  | "resync";

export interface BulkUserTemplate {
  anyconnect_password?: string;
  l2tp_password?: string;
  l2tp_ipsec_psk?: string;
  note?: string | null;
  tags?: string[];
  openvpn_enabled?: boolean;
  wireguard_enabled?: boolean;
  anyconnect_enabled?: boolean;
  l2tp_ipsec_enabled?: boolean;
  data_limit_bytes?: number | null;
  data_limit_mb?: number | null;
  data_limit_gb?: number | null;
  speed_limit_kbps?: number | null;
  max_connections?: number | null;
  expiry_type?: "fixed" | "duration_days" | "first_connection" | "none";
  expiry_days?: number | null;
  is_active?: boolean;
  node_ids: number[];
}

export interface BulkUserCreatePayload {
  usernames?: string[];
  prefix?: string;
  start?: number;
  count?: number;
  template?: BulkUserTemplate;
}

export interface SavedBulkTemplate {
  id: number;
  name: string;
  description: string | null;
  template: BulkUserTemplate;
  is_default: boolean;
  created_at: string;
  updated_at: string;
}

export interface SavedBulkTemplateCreatePayload {
  name: string;
  description?: string | null;
  template: BulkUserTemplate;
  is_default?: boolean;
}

export interface BulkItemError {
  username?: string | null;
  user_id?: number | null;
  message: string;
}

export interface BulkUserCreateResult {
  created: number;
  skipped: number;
  errors: BulkItemError[];
  created_user_ids: number[];
  pending_users?: BulkItemError[];
}

export interface BulkUserActionPayload {
  action: BulkUserAction;
  scope: BulkUserScope;
  user_ids?: number[];
  days?: number;
  data_limit_gb?: number;
}

export interface BulkUserActionResult {
  processed: number;
  failed: number;
  target_count?: number;
  errors: BulkItemError[];
  warnings?: string[];
}

export interface BulkUserActionJobStarted {
  job_id: string;
  status: "pending";
  target_count: number;
}

export interface BulkUserActionJobStatus {
  job_id: string;
  action: string;
  status: string;
  target_count: number;
  processed_count: number;
  failed_count: number;
  errors: BulkItemError[];
  warnings: string[];
  created_at: string;
  completed_at: string | null;
}

export interface BulkScopeIdsResult {
  scope: BulkUserScope;
  count: number;
  user_ids: number[];
}

export interface CursorPage<T> {
  items: T[];
  next_cursor: number | null;
  limit: number;
  total_count?: number | null;
  offset?: number | null;
}

export interface NodeProtocolJournal {
  node_id: number;
  protocol: string;
  unit: string;
  lines: string[];
}

export interface NodeProtocolRuntime {
  id: string;
  sessions: number;
  collection_reliable: boolean;
  unit: string;
  status: string;
  installed: boolean;
}

export interface NodeProtocolStatusSnapshot {
  node_id: number;
  installed_protocols: string[];
  protocols: NodeProtocolRuntime[];
  observed_at: string | null;
}

export interface Node {
  id: number;
  name: string;
  region: string;
  public_endpoint: string;
  agent_endpoint: string;
  status: string;
  hmac_key_id: string;
  last_heartbeat_at: string | null;
  agent_version?: string | null;
  metrics?: Record<string, unknown>;
  openvpn_port?: number | null;
  openvpn_tcp_port?: number | null;
  openvpn_transport?: string | null;
  wireguard_port?: number | null;
  anyconnect_port?: number | null;
  anyconnect_port_udp?: number | null;
  customer_server_address?: string | null;
  effective_customer_server_address?: string;
  created_at: string;
  updated_at: string;
  is_panel_host?: boolean;
  display_name?: string;
}

export interface NodeSessionStats {
  node_id: number;
  session_count: number;
  bytes_up: number;
  bytes_down: number;
  bytes_total: number;
}

export interface NodeCreatePayload {
  name: string;
  region: string;
  public_endpoint: string;
  agent_endpoint: string;
  status?: string;
}

export interface NodeUpdatePayload {
  customer_server_address?: string | null;
  public_endpoint?: string;
  openvpn_port?: number;
  openvpn_tcp_port?: number;
  openvpn_transport?: "tcp" | "udp" | "both";
  wireguard_port?: number;
  anyconnect_port?: number;
  anyconnect_port_udp?: number;
}

export type NodeProvisionProtocol = "openvpn" | "wireguard" | "anyconnect" | "l2tp";

export interface NodeSshIdentity {
  host: string;
  port: number;
  fingerprint: string;
  previous_fingerprints: string[];
  changed: boolean;
}

export interface NodeProvisionSshPayload {
  host_key_fingerprint?: string;
  replace_host_key_fingerprints?: string[];
  host: string;
  port?: number;
  username?: string;
  auth_method: "password" | "key";
  password?: string;
  private_key?: string;
}

export interface NodeProvisionPayload {
  name: string;
  region: string;
  public_endpoint?: string;
  protocols: NodeProvisionProtocol[];
  openvpn_port?: number;
  openvpn_tcp_port?: number;
  openvpn_transport?: "tcp" | "udp" | "both";
  wireguard_port?: number;
  anyconnect_port?: number;
  anyconnect_port_udp?: number;
  customer_server_address?: string;
  panel_api_address?: string;
  panel_api_scheme?: "http" | "https";
  assign_existing_users?: boolean;
  ssh: NodeProvisionSshPayload;
}

export interface NodeDecommissionPayload {
  ssh: NodeProvisionSshPayload;
}

export interface NodeMaintainPayload {
  ssh: NodeProvisionSshPayload;
  panel_api_address?: string;
  panel_api_scheme?: "http" | "https";
}

export type NodeJobKind = "provision" | "decommission" | "reconnect" | "update_agent";
export type NodeJobStatus = "running" | "success" | "failed" | "cancelled";

export interface NodeProvisionStarted {
  job_id: string;
  node_id: number | null;
  kind?: NodeJobKind;
}

export interface NodeProvisionStatus {
  job_id: string;
  node_id: number | null;
  kind?: NodeJobKind;
  status: NodeJobStatus;
  log: string;
  error?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface NodeJobSummary {
  job_id: string;
  node_id: number | null;
  kind: NodeJobKind;
  status: NodeJobStatus;
  error?: string | null;
  last_line: string;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface OpenVpnConfigExport {
  username: string;
  node_id: number;
  filename: string;
  content: string;
  password?: string | null;
}

export interface WireGuardConfigExport {
  username: string;
  node_id: number;
  filename: string;
  content: string;
  qr_payload: string;
  profiles?: Array<{
    filename: string;
    content: string;
    qr_payload: string;
  }>;
}

export type SubscriptionPortalStatus = "active" | "disabled" | "expired" | "pending";

export interface SubscriptionPortalProtocol {
  protocol: "openvpn" | "wireguard" | "anyconnect" | "l2tp";
  label: string;
  enabled: boolean;
  filename: string;
  downloadable: boolean;
  online: boolean;
  active_sessions: number;
  connected_since: string | null;
  connected_since_label: string | null;
  last_seen_at: string | null;
  last_seen_label: string;
}

export interface SubscriptionPortalNode {
  id: number;
  name: string;
  server_address: string;
}

export interface SubscriptionBrandPublic {
  name: string;
  welcome_text: string;
  support_contact: string;
  channel_url: string;
  has_logo: boolean;
  logo_rev: string;
}

export type SubscriptionAppPlatform = "ios" | "android" | "windows" | "macos" | "linux";

export interface SubscriptionAppPlatforms {
  ios: string;
  android: string;
  windows: string;
  macos: string;
  linux: string;
  hidden?: Partial<Record<SubscriptionAppPlatform, boolean>>;
}

export interface SubscriptionAppLinks {
  openvpn: SubscriptionAppPlatforms;
  wireguard: SubscriptionAppPlatforms;
  anyconnect: SubscriptionAppPlatforms;
  l2tp: SubscriptionAppPlatforms;
}

export interface SubscriptionAppearanceAdminRead {
  inherit: boolean;
  theme: AdminThemePublic;
  brand: SubscriptionBrandPublic;
  apps: SubscriptionAppLinks;
}

export type SubscriptionAppVisibility = Partial<Record<keyof SubscriptionAppLinks, Partial<Record<SubscriptionAppPlatform, boolean>>>>;

export interface SubscriptionAppearanceResellerRead {
  app_visibility: SubscriptionAppVisibility;
  inherit: boolean;
  theme: AdminThemePublic;
  brand: SubscriptionBrandPublic;
}

export interface SubscriptionPortalRead {
  status_reason?: "active" | "grace_period" | "time_expired" | "traffic_expired"
    | "time_and_traffic_expired" | "subscription_frozen" | "user_disabled"
    | "reseller_unavailable" | "pending_first_connection" | null;
  username: string;
  status: SubscriptionPortalStatus;
  status_label: string;
  traffic_used_bytes: number;
  traffic_rx_bytes: number;
  traffic_tx_bytes: number;
  traffic_limit_bytes: number | null;
  traffic_label: string;
  expiry_label: string;
  node_id: number | null;
  node_name: string | null;
  nodes: SubscriptionPortalNode[];
  protocols: SubscriptionPortalProtocol[];
  downloads_allowed: boolean;
  is_online: boolean;
  active_sessions: number;
  online_protocols: string[];
  last_online_at: string | null;
  last_online_label: string;
  expiry_at: string | null;
  expiry_days_left: number | null;
  brand: SubscriptionBrandPublic;
  theme: AdminThemePublic;
  apps: SubscriptionAppLinks;
}

export interface UserSubscriptionLink {
  token: string;
  path: string;
  url: string;
}

export interface ApiErrorBody {
  detail?:
    | string
    | { msg: string }[]
    | { error?: string; reason?: string; days_remaining?: number; detected_ip?: string };
}

export interface AdminSession {
  session_id: string;
  username: string;
  user_id: number;
  protocol: string;
  node_id: number;
  node_name: string;
  is_panel_host?: boolean;
  connected_at: string;
  last_seen: string | null;
  bytes_up: number;
  bytes_down: number;
  active: boolean;
  client_ip: string | null;
}

export interface TrafficSummary {
  total_users: number;
  active_users: number;
  total_active_sessions: number;
  total_bytes: number;
  total_rx_bytes?: number;
  total_tx_bytes?: number;
  traffic_today: number;
  traffic_today_down?: number;
  traffic_today_up?: number;
  traffic_month: number;
  live_session_bytes?: number;
  live_by_protocol?: ProtocolTrafficBreakdown[];
}

export interface ResellerOverviewAlert {
  id: number;
  username: string;
  reasons: ("expiring" | "low_traffic")[];
  expires_at?: string;
  remaining_bytes?: number;
}

export interface ResellerOverviewAlerts {
  users: ResellerOverviewAlert[];
  expires_within_days: number;
  remaining_percent_threshold: number;
}

export interface TrafficRankItem {
  id: number;
  label: string;
  rx_bytes: number;
  tx_bytes: number;
  total_bytes: number;
}

export interface TrafficAnalytics {
  unattributed_rx_bytes?: number;
  unattributed_tx_bytes?: number;
  summary: TrafficSummary;
  series: TrafficPeriodPoint[];
  panel_history_series?: TrafficPeriodPoint[];
  period_totals?: { panel_history: TrafficVolume; current_accounts: TrafficVolume };
  top_users: TrafficRankItem[];
  top_nodes: TrafficRankItem[];
  by_protocol: ProtocolTrafficBreakdown[];
}

export interface TrafficVolume {
  bytes_up: number;
  bytes_down: number;
  bytes_total: number;
}

export interface TrafficPeriodPoint extends TrafficVolume {
  period_start: string;
}

export interface ProtocolTrafficBreakdown {
  protocol: string;
  rx_bytes: number;
  tx_bytes: number;
  total_bytes: number;
}

export interface UserTrafficReport {
  unattributed_rx_bytes?: number;
  unattributed_tx_bytes?: number;
  user_id: number;
  username: string;
  rx_total_bytes: number;
  tx_total_bytes: number;
  total_bytes: number;
  limit_bytes: number | null;
  by_protocol: ProtocolTrafficBreakdown[];
  daily: TrafficPeriodPoint[];
  weekly: TrafficPeriodPoint[];
  monthly: TrafficPeriodPoint[];
}

export interface AuditLogEntry {
  id: number;
  actor_user_id: number | null;
  actor_username?: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  ip_address: string | null;
  user_agent: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface PanelEventEntry {
  id: number;
  severity: string;
  source: string;
  logger_name: string | null;
  message: string;
  context: Record<string, unknown>;
  created_at: string;
}

export interface PanelEventSummary {
  window_hours: number;
  error_count: number;
  warn_count: number;
  info_count: number;
}

export interface AnyConnectConfigExport {
  username: string;
  node_id: number;
  server: string;
  password: string | null;
  profile: string;
  config: string;
  filename: string;
}

export interface L2tpConfigExport {
  username: string;
  node_id: number;
  server: string;
  password: string | null;
  ipsec_psk: string | null;
  config: string;
  filename: string;
}

export interface ServiceStatus {
  id: string;
  unit: string;
  status: string;
}

export interface HostStatus {
  cpu_percent: number;
  memory_percent: number;
  disk_percent: number;
  load_average: number;
  uptime_seconds: number;
  cpu_cores?: number;
  memory_total_bytes?: number;
  memory_used_bytes?: number;
  memory_available_bytes?: number;
  disk_total_bytes?: number;
  disk_used_bytes?: number;
  swap_total_bytes?: number;
  swap_used_bytes?: number;
  swap_percent?: number;
  services: ServiceStatus[];
  runtime_profile?: string | null;
  runtime_server_tier?: string | null;
  runtime_workload_tier?: string | null;
}

export interface ServiceRestartResult {
  service_id: string;
  unit: string;
  status: string;
  message: string;
  ok?: boolean;
  log_tail?: string[];
}

export interface ServiceJournalResponse {
  service_id: string;
  unit: string;
  status: string;
  lines: string[];
  truncated: boolean;
  message: string | null;
}

export interface PanelPatchResult {
  success: boolean;
  api_version: string;
  ui_version: string | null;
  steps: string[];
  log_tail: string;
}

export interface PanelBackupItem {
  id: string;
  created_at: string;
  size_bytes: number;
  has_database: boolean;
  has_panel_env: boolean;
  has_agent_env: boolean;
  has_runtime_env: boolean;
  has_ui_env: boolean;
  has_sub_ui_env: boolean;
  has_config_backups?: boolean;
  has_agent_state?: boolean;
  has_patch_bundle?: boolean;
  has_vpn_identity?: boolean;
  has_ssl?: boolean;
  has_admin_theme?: boolean;
  files: string[];
}

export interface PanelBackupCreateResult {
  id: string;
  created_at: string;
  size_bytes: number;
  has_database: boolean;
  message: string;
  ui_port?: number;
  path_prefix?: string;
}

export interface PanelBackupRestoreResult {
  operation_id?: string | null;
  id: string;
  message: string;
  log_tail: string;
  ui_port?: number;
  path_prefix?: string;
}

export interface PanelBackupJobStarted {
  operation_id?: string | null;
  job_id: string;
  status: "pending";
  job_type: "create" | "restore";
}

export interface PanelBackupJobStatus {
  job_id: string;
  job_type: "create" | "restore";
  status: string;
  backup_id: string | null;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
  create_result: PanelBackupCreateResult | null;
  restore_result: PanelBackupRestoreResult | null;
}

export interface AdminThemeColorPack {
  textPrimary?: string | null;
  textMuted?: string | null;
  accent?: string | null;
  accentGradient?: string | null;
}

export interface AdminThemePublic {
  kind: "apadana-theme";
  version: 1;
  light: AdminThemeColorPack;
  dark: AdminThemeColorPack;
}

export type AdminThemeUpdate = AdminThemePublic;

export interface PanelSettingsPublic {
  path_prefix: string;
  default_locale?: string;
  display_calendar?: "jalali" | "gregorian";
  display_timezone?: "asia_tehran" | "utc";
  theme?: AdminThemePublic;
}

export interface SubscriptionSettingsPublic {
  path_prefix: string;
  ui_port: number;
  default_locale?: string;
  display_calendar?: "jalali" | "gregorian";
  display_timezone?: "asia_tehran" | "utc";
}

export interface TelegramSettings {
  enabled: boolean;
  chat_id: string;
  notify_node_offline: boolean;
  notify_user_expired: boolean;
  notify_login: boolean;
  notify_system: boolean;
  backup_enabled: boolean;
  backup_interval_minutes: number;
  backup_next_run_hint: string;
  configured: boolean;
  token_hint: string;
}

export interface ResellerStats {
  user_count: number;
  active_user_count: number;
  usage_bytes: number;
  allocated_bytes: number;
  pool_exceeded: boolean;
  unlimited_user_count: number;
}

export interface ResellerListItem {
  id: number;
  admin_id: number;
  username: string;
  is_active: boolean;
  max_users: number | null;
  traffic_pool_bytes: number | null;
  cap_allocation: boolean;
  expires_at?: string | null;
  expired?: boolean;
  speed_limit_kbps?: number | null;
  allow_tiered_speed?: boolean;
  tiered_speed?: (TieredSpeedConfig & { preset_name?: string | null }) | null;
  allowed_protocols: string[];
  allowed_node_ids: number[];
  note: string | null;
  last_login_at: string | null;
  created_at: string;
  stats: ResellerStats;
  panel_domain?: string;
  panel_path_prefix?: string;
  panel_port?: number | null;
  panel_listening?: boolean;
  panel_login_url?: string;
  sub_domain?: string;
  sub_path_prefix?: string;
  sub_port?: number | null;
}

export interface ResellerDeleteJobStarted {
  job_id: string;
  status: string;
  target_count: number;
}

export interface ResellerDeleteJobStatus {
  job_id: string;
  reseller_id: number;
  reseller_username: string;
  status: string;
  target_count: number;
  processed_count: number;
  failed_count: number;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface ResellerSelfRead {
  username: string;
  max_users: number | null;
  traffic_pool_bytes: number | null;
  cap_allocation: boolean;
  expires_at?: string | null;
  expired?: boolean;
  speed_limit_kbps?: number | null;
  allow_tiered_speed?: boolean;
  tiered_speed?: (TieredSpeedConfig & { preset_name?: string | null }) | null;
  allowed_protocols: string[];
  allowed_node_ids: number[];
  stats: ResellerStats;
}

export interface PanelSettingsRead {
  path_prefix: string;
  panel_url_path: string;
  server_address: string;
  node_api_url?: string;
  detected_server_address?: string;
  effective_server_address?: string;
  ui_port: number;
  subscription_ui_port: number;
  subscription_path_prefix: string;
  subscription_url_path: string;
  subscription_server_address?: string;
  effective_subscription_server_address?: string;
  default_locale?: string;
  display_calendar: "jalali" | "gregorian";
  display_timezone: "asia_tehran" | "utc";
  subscription_link_example?: string;
  subscription_port_apply?: {
    id: string;
    target_port: number;
    phase: string;
    reason?: string;
  } | null;
}

export type SslSurfaceId = "panel" | "subscription" | "reseller";
export type SslMode = "auto" | "manual";
export type SslStatus = "inactive" | "pending" | "active" | "error";

export interface SslBindingRead {
  id: number;
  surface: string;
  hostname: string;
  mode: SslMode;
  status: SslStatus;
  expires_at: string | null;
  last_error: string;
  issue_stage?: string;
  issue_error?: string;
  issuer: string;
  public_url: string;
  locked: boolean;
  reseller_id?: number;
  is_primary?: boolean;
  dns_ok?: boolean | null;
  dns_warning?: string;
  target_label?: string;
}

export type SslSurfaceRead = SslBindingRead;

export interface SslTargetRead {
  surface: string;
  reseller_id: number;
  label: string;
  username?: string;
  listen_port?: number | null;
}

export interface PanelSslSettingsRead {
  acme_email: string;
  host_available: boolean;
  bindings?: SslBindingRead[];
  targets?: SslTargetRead[];
  surfaces: SslBindingRead[];
}

export type ProtocolId = "openvpn" | "wireguard" | "anyconnect" | "l2tp";

export interface ProtocolSettingsRead {
  protocol: ProtocolId;
  label: string;
  installed: boolean;
  service_status: string;
  config_path: string;
  config_content: string;
  port: number | null;
  port_tcp?: number | null;
  applied_port?: number | null;
  applied_port_tcp?: number | null;
  applied_port_udp?: number | null;
  applied_transport?: "udp" | "tcp" | "both" | null;
  port_udp: number | null;
  transport: "udp" | "tcp" | "both" | null;
  ports_readonly: string[];
  secondary_config_path: string | null;
  secondary_config_content: string | null;
  can_edit_port: boolean;
  can_edit_transport: boolean;
  ipsec_psk_configured: boolean;
  can_edit_ipsec_psk: boolean;
  ipsec_psk?: string | null;
  config_name?: string;
  can_edit_config_name?: boolean;
}

export interface ProtocolListResponse {
  protocols: ProtocolSettingsRead[];
}

export interface PskRotationProgress {
  id: string;
  origin_node_id?: number | null;
  sequence?: number;
  skipped?: number;
  status: string;
  total: number;
  applied: number;
  pending: number;
  failed: number;
  superseded: number;
  hosts: { node_id: number; name: string; status: string; error?: string | null }[];
}

export interface ProtocolSettingsUpdateResult {
  protocol: ProtocolId;
  restarted: boolean;
  service_status: string;
  settings: ProtocolSettingsRead;
  message: string;
  failed_hosts?: string[];
  psk_rotation_id?: string | null;
  psk_rotation?: PskRotationProgress | null;
}

export interface ApiKeyRead {
  id: number;
  name: string;
  prefix: string;
  scopes: string[];
  rate_limit_per_minute: number;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
  rotated_from_id: number | null;
}

export interface ApiKeyCreated extends ApiKeyRead {
  key: string;
}

export interface ApiKeyListResponse {
  items: ApiKeyRead[];
  grantable_scopes: string[];
  active_count: number;
  max_active: number;
}


export type TieredSpeedMode = "gb" | "percent";
export type TieredSpeedWindow = "12h" | "24h" | "7d" | "30d" | "total";

export interface SpeedTier {
  threshold: number;
  speed_mbps: number;
}

export interface TieredSpeedConfig {
  enabled: boolean;
  preset_id?: number | null;
  mode: TieredSpeedMode;
  window: TieredSpeedWindow;
  tiers: SpeedTier[];
}

export interface TieredSpeedState extends TieredSpeedConfig {
  preset_name?: string | null;
  active_tier_index: number;
  effective_speed_kbps: number | null;
  window_used_bytes: number;
  enforced_by_reseller?: boolean;
}

export interface SpeedTierPreset {
  id: number;
  name: string;
  mode: TieredSpeedMode;
  window: TieredSpeedWindow;
  tiers: SpeedTier[];
  linked_users_count: number;
  created_at: string;
  updated_at: string;
}

export interface SpeedTierPresetInput {
  name: string;
  mode: TieredSpeedMode;
  window: TieredSpeedWindow;
  tiers: SpeedTier[];
}
