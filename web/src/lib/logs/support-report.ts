import { PANEL_VERSION } from "@/lib/version";
import { eventOperatorHint, sourceLabel } from "@/lib/logs/labels";
import { PANEL_HOST_LABEL } from "@/lib/node-utils";
import { formatBytes, formatDuration } from "@/lib/utils";
import type { HostStatus, Node, PanelEventEntry, PanelEventSummary } from "@/types/api";

export interface SupportSystemInfo {
  host?: HostStatus;
  nodes?: Node[];
  userCount?: number;
}


function safeLabel(value: string, maxLen = 64): string {
  return value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, maxLen);
}

function systemInfoLines(info: SupportSystemInfo): string[] {
  const lines: string[] = ["", "── System info ──"];
  lines.push(`Panel version:  ${PANEL_VERSION}`);

  const host = info.host;
  if (host) {
    const cores = host.cpu_cores ?? 0;
    lines.push(
      `CPU:            ${host.cpu_percent.toFixed(1)}% of ${cores || "?"} core(s), load ${host.load_average}`,
    );
    lines.push(
      `RAM:            ${formatBytes(host.memory_used_bytes ?? 0)} / ${formatBytes(
        host.memory_total_bytes ?? 0,
      )} (${host.memory_percent.toFixed(1)}%)`,
    );
    lines.push(
      `Disk:           ${formatBytes(host.disk_used_bytes ?? 0)} / ${formatBytes(
        host.disk_total_bytes ?? 0,
      )} (${host.disk_percent.toFixed(1)}%)`,
    );
    if (host.swap_total_bytes) {
      lines.push(
        `Swap:           ${formatBytes(host.swap_used_bytes ?? 0)} / ${formatBytes(
          host.swap_total_bytes,
        )}`,
      );
    }
    lines.push(`Uptime:         ${formatDuration(Math.round(host.uptime_seconds))}`);
    if (host.runtime_profile) {
      const tiers = [host.runtime_server_tier, host.runtime_workload_tier]
        .filter(Boolean)
        .join(" / ");
      lines.push(`Scale profile:  ${host.runtime_profile}${tiers ? ` (${tiers})` : ""}`);
    }
    if (host.services.length > 0) {
      lines.push("Services:");
      for (const svc of host.services) {
        lines.push(`  ${safeLabel(svc.id, 24).padEnd(12)} ${safeLabel(svc.status, 24)}`);
      }
    }
  } else {
    lines.push("Host metrics:   unavailable (panel API did not answer)");
  }

  if (info.userCount != null) {
    lines.push(`Users:          ${info.userCount}`);
  }
  const nodes = info.nodes;
  if (nodes) {
    const panelHosts = nodes.filter((n) => n.is_panel_host);
    const remotes = nodes.filter((n) => !n.is_panel_host);
    if (panelHosts.length && remotes.length === 0) {
      lines.push(`Nodes:          0 (+${panelHosts.length} panel host)`);
    } else if (panelHosts.length) {
      lines.push(
        `Nodes:          ${remotes.length} (+${panelHosts.length} panel host)`,
      );
    } else {
      lines.push(`Nodes:          ${nodes.length}`);
    }
    for (const node of nodes) {
      const version = (node.agent_version ?? "").trim();
      const hostTag = node.is_panel_host ? " [panel host]" : "";
      lines.push(
        `  ${safeLabel(node.name).padEnd(24)} ${safeLabel(node.status, 16).padEnd(12)} agent ${
          version ? `v${version}` : "unknown"
        }${hostTag}`,
      );
    }
  }
  return lines;
}

const REPORT_WINDOW_HOURS = 168;
const REPORT_EVENT_LIMIT = 500;

export { REPORT_EVENT_LIMIT, REPORT_WINDOW_HOURS };

export function reportWindowFromIso(hours = REPORT_WINDOW_HOURS): string {
  const since = new Date(Date.now() - hours * 60 * 60 * 1000);
  return since.toISOString();
}

export function formatEventBlock(event: PanelEventEntry): string {
  const lines: string[] = [
    `[#${event.id}] ${event.created_at} | ${event.severity.toUpperCase()} | ${sourceLabel(event.source)}`,
    `Message: ${event.message}`,
  ];
  if (event.logger_name) {
    lines.push(`Logger: ${event.logger_name}`);
  }
  const hint = eventOperatorHint(event.message, event.context);
  if (hint) {
    lines.push(`Note: ${hint}`);
  }
  const ctx = event.context;
  if (ctx.exception_type) lines.push(`Exception: ${String(ctx.exception_type)}`);
  if (ctx.protocol) lines.push(`Protocol: ${String(ctx.protocol)}`);
  if (ctx.is_panel_host || ctx.host_label) {
    lines.push(`Panel host: ${String(ctx.host_label ?? PANEL_HOST_LABEL)}`);
  } else if (ctx.node_name || ctx.node_id) {
    lines.push(`Node: ${ctx.node_name ?? "?"} (#${ctx.node_id ?? "?"})`);
  }
  if (ctx.user_id) lines.push(`User ID: ${String(ctx.user_id)}`);
  if (typeof ctx.stack === "string" && ctx.stack.trim()) {
    lines.push("Stack:", ctx.stack.trim());
  }
  const extra = { ...ctx };
  for (const key of ["exception_type", "protocol", "host_label", "node_name", "node_id", "user_id", "stack", "is_panel_host"]) {
    delete extra[key];
  }
  if (Object.keys(extra).length > 0) {
    lines.push(`Context: ${JSON.stringify(extra)}`);
  }
  return lines.join("\n");
}

export function buildSupportReport(options: {
  events: PanelEventEntry[];
  summary?: PanelEventSummary;
  panelUrl?: string;
  note?: string;
  windowHours?: number;
  systemInfo?: SupportSystemInfo;
}): string {
  const {
    events,
    summary,
    panelUrl,
    note,
    windowHours = REPORT_WINDOW_HOURS,
    systemInfo,
  } = options;
  const generated = new Date().toISOString();
  const lines: string[] = [
    "═══════════════════════════════════════",
    "  Apadana Panel — Diagnostic Report",
    "═══════════════════════════════════════",
    "",
    `Generated:     ${generated}`,
    `Panel version: ${PANEL_VERSION}`,
    `Log window:    last ${windowHours} hours`,
  ];
  if (panelUrl) {
    lines.push(`Panel URL:     ${panelUrl}`);
  }
  if (systemInfo) {
    lines.push(...systemInfoLines(systemInfo));
  }
  if (summary) {
    lines.push(
      "",
      `Last ${summary.window_hours}h summary:`,
      `  Errors:   ${summary.error_count}`,
      `  Warnings: ${summary.warn_count}`,
      `  Info:     ${summary.info_count}`,
    );
  }
  if (note?.trim()) {
    lines.push("", "Admin note:", note.trim());
  }
  lines.push(
    "",
    `Events included: ${events.length} (newest first)`,
    "",
  );
  if (events.length === 0) {
    lines.push("(No operational events in this window.)");
  } else {
    events.forEach((event, index) => {
      if (index > 0) lines.push("", "---", "");
      lines.push(formatEventBlock(event));
    });
  }
  lines.push("", "═══════════════════════════════════════");
  lines.push("Send this report to your panel administrator / support.");
  return lines.join("\n");
}

export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function supportReportFilename(hours = REPORT_WINDOW_HOURS): string {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
  return `apadana-logs-${hours}h-${stamp}.txt`;
}
