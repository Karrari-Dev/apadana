
import { t } from "@/lib/i18n";

export type TranslateFn = (key: string, vars?: Record<string, string | number>) => string;

const AUDIT_ACTION_KEYS: Record<string, string> = {
  "auth.login": "logs.auditActions.authLogin",
  "auth.login.failed": "logs.auditActions.authLoginFailed",
  "auth.setup": "logs.auditActions.authSetup",
  "auth.profile.update": "logs.auditActions.authProfileUpdate",
  "user.create": "logs.auditActions.userCreate",
  "user.update": "logs.auditActions.userUpdate",
  "user.delete": "logs.auditActions.userDelete",
  "user.node_sync": "logs.auditActions.userNodeSync",
  "user.node_resync": "logs.auditActions.userNodeResync",
  "settings.path_prefix.update": "logs.auditActions.settingsPathPrefix",
  "settings.ui_port.update": "logs.auditActions.settingsUiPort",
  "settings.server_address.update": "logs.auditActions.settingsServerAddress",
  "settings.default_locale.update": "logs.auditActions.settingsDefaultLocale",
  "settings.display_time.update": "logs.auditActions.settingsDisplayTime",
  "settings.subscription.update": "logs.auditActions.settingsSubscription",
  "settings.ssl.update": "logs.auditActions.settingsSslUpdate",
  "settings.ssl.disable": "logs.auditActions.settingsSslDisable",
  "settings.subscription_port.update": "logs.auditActions.settingsSubscriptionPort",
  "settings.subscription_path.update": "logs.auditActions.settingsSubscriptionPath",
  "service.restart": "logs.auditActions.serviceRestart",
  "traffic.reset": "logs.auditActions.trafficReset",
  "logs.purge": "logs.auditActions.logsPurge",
  LIMIT_REJECT: "logs.auditActions.limitReject",
};

const SOURCE_KEYS: Record<string, string> = {
  panel: "logs.filters.sourcePanel",
  agent: "logs.filters.sourceAgent",
  collector: "logs.filters.sourceCollector",
  sync: "logs.filters.sourceSync",
  openvpn: "logs.filters.sourceOpenvpn",
  wireguard: "logs.filters.sourceWireguard",
  anyconnect: "logs.filters.sourceAnyconnect",
  l2tp: "logs.filters.sourceL2tp",
};

const CONTEXT_FIELD_KEYS: Record<string, string> = {
  exception_type: "logs.context.exceptionType",
  protocol: "logs.context.protocol",
  node_id: "logs.context.nodeId",
  node_name: "logs.context.nodeName",
  host_label: "logs.context.hostLabel",
  user_id: "logs.context.userId",
  level: "logs.context.level",
  request_id: "logs.context.requestId",
  correlation_id: "logs.context.correlationId",
};

const TARGET_TYPE_KEYS: Record<string, string> = {
  user: "logs.targets.user",
  node: "logs.targets.node",
  settings: "logs.targets.settings",
  admin: "logs.targets.admin",
  reseller: "logs.targets.reseller",
  system: "logs.targets.system",
  service: "logs.targets.service",
  traffic: "logs.targets.traffic",
};

export const AUDIT_ACTION_FILTERS = [
  "auth.login",
  "auth.login.failed",
  "auth.setup",
  "user.create",
  "user.update",
  "user.delete",
  "user.node_sync",
  "user.node_resync",
  "settings.path_prefix.update",
  "settings.ui_port.update",
  "settings.server_address.update",
  "settings.default_locale.update",
  "settings.display_time.update",
  "settings.subscription.update",
  "settings.ssl.update",
  "settings.ssl.disable",
  "service.restart",
  "traffic.reset",
  "logs.purge",
  "LIMIT_REJECT",
] as const;

export type OperatorHintRef = { key: string; vars?: Record<string, string | number> };

export function auditActionKey(action: string): string | undefined {
  return AUDIT_ACTION_KEYS[action];
}

export function auditActionLabel(action: string): string {
  const key = AUDIT_ACTION_KEYS[action];
  return key ? t("en", key) : action;
}

export function translateAuditAction(action: string, tr: TranslateFn): string {
  const key = AUDIT_ACTION_KEYS[action];
  return key ? tr(key) : action;
}

export function sourceLabel(source: string): string {
  const key = SOURCE_KEYS[source];
  return key ? t("en", key) : source;
}

export function translateSource(source: string, tr: TranslateFn): string {
  const key = SOURCE_KEYS[source];
  return key ? tr(key) : source;
}

export function translateSeverity(severity: string, tr: TranslateFn): string {
  const value = severity.toLowerCase();
  if (value === "error" || value === "critical") return tr("logs.filters.severityError");
  if (value === "warn" || value === "warning") return tr("logs.filters.severityWarn");
  if (value === "info") return tr("logs.filters.severityInfo");
  return severity;
}

export function eventOperatorHintRef(
  message: string,
  context: Record<string, unknown>,
): OperatorHintRef | null {
  const lower = message.toLowerCase();

  if (
    lower.includes("orphan peer") ||
    lower.includes("no matching panel user") ||
    lower.includes("stale sessions") ||
    lower.includes("panel host has")
  ) {
    const countMatch = message.match(/\d+/);
    return { key: "logs.hints.orphanPeers", vars: { n: countMatch?.[0] ?? "—" } };
  }

  if (lower.includes("collector cycle failed") || lower.includes("connecterror")) {
    return { key: "logs.hints.collectorUnreachable" };
  }

  if (lower.includes("session sync failed")) {
    const protocol = typeof context.protocol === "string" ? context.protocol : null;
    return protocol
      ? { key: "logs.hints.sessionSyncFailedProtocol", vars: { protocol } }
      : { key: "logs.hints.sessionSyncFailed" };
  }

  if (lower.includes("management collection failed")) {
    return { key: "logs.hints.openvpnManagement" };
  }

  if (lower.includes("wireguard traffic collection failed")) {
    if (lower.includes("permissionerror")) {
      return { key: "logs.hints.wgPermission" };
    }
    return { key: "logs.hints.wgStats" };
  }

  if (lower.includes("anyconnect traffic collection failed")) {
    return { key: "logs.hints.ocservStats" };
  }

  if (lower.includes("l2tp traffic collection failed")) {
    return { key: "logs.hints.l2tpStats" };
  }

  if (lower.includes("node sync") || lower.includes("sync failed")) {
    return { key: "logs.hints.nodeSync" };
  }

  if (lower.includes("traffic limit")) {
    return { key: "logs.hints.trafficLimit" };
  }

  return null;
}

export function eventOperatorHint(message: string, context: Record<string, unknown>): string | null {
  const ref = eventOperatorHintRef(message, context);
  return ref ? t("en", ref.key, ref.vars) : null;
}

export function translateEventOperatorHint(
  message: string,
  context: Record<string, unknown>,
  tr: TranslateFn,
): string | null {
  const ref = eventOperatorHintRef(message, context);
  return ref ? tr(ref.key, ref.vars) : null;
}

export function contextFieldLabel(key: string): string {
  const i18nKey = CONTEXT_FIELD_KEYS[key];
  return i18nKey ? t("en", i18nKey) : key;
}

export function translateContextField(key: string, tr: TranslateFn): string {
  const i18nKey = CONTEXT_FIELD_KEYS[key];
  return i18nKey ? tr(i18nKey) : key;
}

export function translateTargetType(targetType: string, tr: TranslateFn): string {
  const key = TARGET_TYPE_KEYS[targetType];
  return key ? tr(key) : targetType;
}

export const CONTEXT_DISPLAY_KEYS = [
  "exception_type",
  "protocol",
  "host_label",
  "node_name",
  "node_id",
  "user_id",
  "level",
  "request_id",
  "correlation_id",
] as const;
