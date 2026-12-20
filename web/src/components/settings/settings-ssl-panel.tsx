"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { settingsApi } from "@/lib/api/endpoints";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { ErrorState } from "@/components/enterprise/error-state";
import { canWriteSettings } from "@/lib/permissions";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import shellStyles from "@/components/layout/panel-shell.module.css";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { DropdownSelect } from "@/components/ui/dropdown-select";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { MessageKey } from "@/lib/i18n";
import { panelPath, prefixFromPathname, readImmediatePanelPrefix } from "@/lib/panel-path";
import { formatDate } from "@/lib/utils";
import type { PanelSslSettingsRead, SslBindingRead, SslMode, SslStatus } from "@/types/api";

const STATUS_LABEL: Record<SslStatus, MessageKey> = {
  inactive: "settingsSsl.status.inactive",
  pending: "settingsSsl.status.pending",
  active: "settingsSsl.status.active",
  error: "settingsSsl.status.error",
};

const STAGES = ["queued", "prepare", "listener", "dns", "reachability", "certbot", "package_index", "package_install", "acme", "validate", "activate"] as const;
const REASONS = [
  "helper_unavailable", "prepare_storage", "rate_limited", "dns_lookup", "port_busy", "port_unreachable",
  "request_timeout", "apt_update", "apt_install", "certificate_files", "certificate_pair", "certificate_hostname",
  "certificate_dates", "acme_caa", "acme_connection", "certificate_save", "acme_validation",
] as const;

function issueStage(row: SslBindingRead) {
  return STAGES.find((stage) => stage === row.issue_stage) ?? (row.status === "pending" ? "queued" : null);
}

function issueReason(row: SslBindingRead) {
  return REASONS.find((reason) => reason === row.issue_error) ?? "unknown";
}

function issueCheckURL(row: SslBindingRead, settings: PanelSslSettingsRead | null): string {
  if (typeof window === "undefined" || row.reseller_id || row.surface !== "panel") return "";
  const port = settings?.targets?.find((target) => target.surface === "panel" && !target.reseller_id)?.listen_port;
  if (!port || !/^[a-z0-9][a-z0-9.-]+$/.test(row.hostname)) return "";
  const prefix = readImmediatePanelPrefix() || prefixFromPathname(new URL(window.location.href).pathname);
  const origin = port === 443 ? "https://" + row.hostname : "https://" + row.hostname + ":" + port;
  return new URL(panelPath("/login/", prefix), origin).href;
}

async function probePanelHttpsReady(httpsUrl: string): Promise<boolean> {
  if (!httpsUrl || typeof fetch === "undefined") return false;
  try {
    const probeUrl = new URL("/api/v1/settings/panel/public", httpsUrl).href;
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timeoutId = controller ? window.setTimeout(() => controller.abort(), 2500) : null;
    try {
      await fetch(probeUrl, {
        cache: "no-store",
        mode: "no-cors",
        ...(controller ? { signal: controller.signal } : {}),
      });
      return true;
    } finally {
      if (timeoutId !== null) window.clearTimeout(timeoutId);
    }
  } catch {
    return false;
  }
}

type Draft = {
  hostname: string;
  target: string;
  mode: SslMode;
  certificatePath: string;
  privateKeyPath: string;
};

function emptyDraft(): Draft {
  return {
    hostname: "",
    target: "panel:0",
    mode: "auto",
    certificatePath: "",
    privateKeyPath: "",
  };
}

function statusVariant(status: SslStatus): "success" | "warning" | "destructive" | "muted" {
  if (status === "active") return "success";
  if (status === "pending") return "warning";
  if (status === "error") return "destructive";
  return "muted";
}

function isAbsoluteFilePath(path: string): boolean {
  return path.startsWith("/") && !path.endsWith("/") && !/[\r\n\0]/.test(path);
}

function parseTarget(value: string): { surface: string; reseller_id: number } {
  const [surface, rawId] = value.split(":");
  return { surface: surface || "panel", reseller_id: Number(rawId || 0) || 0 };
}

function formatTargetLabel(
  t: (key: string, vars?: Record<string, string | number>) => string,
  surface: string,
  resellerId: number,
  username = "",
): string {
  if (!resellerId) {
    if (surface === "subscription") return t("settingsSsl.targets.subscription");
    if (surface === "reseller") return t("settingsSsl.surfaces.reseller.title");
    return t("settingsSsl.targets.panel");
  }
  const name = username || String(resellerId);
  return t(
    surface === "subscription"
      ? "settingsSsl.targets.resellerSubscription"
      : "settingsSsl.targets.resellerPanel",
    { username: name },
  );
}

export function SettingsSslPanel() {
  const { t } = useI18n();
  const canWrite = canWriteSettings(useAdminSession()?.permissions);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [busy, setBusy] = useState<"issue" | "email" | number | null>(null);
  const [email, setEmail] = useState("");
  const [data, setData] = useState<PanelSslSettingsRead | null>(null);
  const [draft, setDraft] = useState<Draft>(emptyDraft());
  const [pollUnavailable, setPollUnavailable] = useState(false);
  const ownIssues = useRef(new Set<string>());
  const dataRef = useRef<PanelSslSettingsRead | null>(null);
  dataRef.current = data;
  const [pendingRemove, setPendingRemove] = useState<SslBindingRead | null>(null);

  function applyRead(next: PanelSslSettingsRead) {
    setData(next);
    setEmail(next.acme_email);
  }

  const reload = useCallback(() => {
    setLoading(true);
    setLoadError(false);
    void settingsApi
      .ssl()
      .then(applyRead)
      .catch(() => setLoadError(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  const selectedTarget = useMemo(() => {
    const { surface, reseller_id } = parseTarget(draft.target);
    return (data?.targets ?? []).find(
      (item) => item.surface === surface && Number(item.reseller_id || 0) === reseller_id,
    );
  }, [data, draft.target]);
  const resellerNeedsPort = Boolean(selectedTarget?.reseller_id && !selectedTarget.listen_port);

  const targetOptions = useMemo(() => {
    const fromApi = (data?.targets ?? []).map((item) => ({
      value: `${item.surface}:${item.reseller_id}`,
      label: formatTargetLabel(t, item.surface, item.reseller_id, item.username),
    }));
    if (fromApi.length) return fromApi;
    return [
      { value: "panel:0", label: t("settingsSsl.targets.panel") },
      { value: "subscription:0", label: t("settingsSsl.targets.subscription") },
    ];
  }, [data, t]);

  const announceIssued = useCallback((next: PanelSslSettingsRead, hostname: string) => {
    const row = (next.bindings ?? next.surfaces ?? []).find((item) => item.hostname === hostname);
    if (row?.status === "active" && row.public_url) {
      toast.success(t("settingsSsl.toasts.appliedAt", { url: row.public_url }));
      return;
    }
    toast.success(t("settingsSsl.toasts.applied"));
  }, [t]);

  const followPanelLock = useCallback((next: PanelSslSettingsRead, hostname: string) => {
    if (typeof window === "undefined") return;
    const entry = (next.bindings ?? next.surfaces ?? []).find(
      (item) => item.hostname === hostname && item.surface === "panel" && !item.reseller_id,
    );
    if (!entry?.locked || !entry.public_url) return;
    const target = new URL(entry.public_url, window.location.href);
    if (window.location.origin === target.origin) return;
    toast.info(t("settingsSsl.toasts.redirecting"));
    window.setTimeout(() => window.location.assign(entry.public_url), 2500);
  }, [t]);

  const hasPending = (data?.bindings ?? data?.surfaces ?? []).some((row) => row.mode === "auto" && row.status === "pending");

  useEffect(() => {
    if (!hasPending) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    let failures = 0;
    async function poll() {
      try {
        const next = await settingsApi.ssl();
        if (stopped) return;
        failures = 0;
        setPollUnavailable(false);
        setData(next);
        for (const row of next.bindings ?? next.surfaces ?? []) {
          if (!ownIssues.current.has(row.hostname) || (row.status !== "active" && row.status !== "error")) continue;
          ownIssues.current.delete(row.hostname);
          if (row.status === "active") {
            announceIssued(next, row.hostname);
            followPanelLock(next, row.hostname);
          } else {
            toast.error(t("settingsSsl.toasts.applyFailed"), { description: t(`settingsSsl.progress.reason.${issueReason(row)}`) });
          }
        }
      } catch {
        if (stopped) return;
        const current = dataRef.current;
        if (typeof window !== "undefined" && window.location.protocol === "http:") {
          const pendingPanel = (current?.bindings ?? current?.surfaces ?? []).find(
            (row) => row.surface === "panel" && !row.reseller_id && row.mode === "auto" && row.status === "pending",
          );
          if (pendingPanel) {
            const httpsUrl = issueCheckURL(pendingPanel, current);
            if (httpsUrl && (await probePanelHttpsReady(httpsUrl))) {
              if (stopped) return;
              stopped = true;
              ownIssues.current.delete(pendingPanel.hostname);
              setPollUnavailable(false);
              toast.success(t("settingsSsl.toasts.appliedAt", { url: httpsUrl }));
              toast.info(t("settingsSsl.toasts.redirecting"));
              window.setTimeout(() => window.location.assign(httpsUrl), 2500);
              return;
            }
          }
        }
        if (!stopped && ++failures > 1) setPollUnavailable(true);
      }
      if (!stopped) timer = setTimeout(() => void poll(), failures > 1 ? 5000 : 2000);
    }
    timer = setTimeout(() => void poll(), 2000);
    return () => { stopped = true; clearTimeout(timer); };
  }, [hasPending, announceIssued, followPanelLock, t]);

  function handleIssueState(next: PanelSslSettingsRead, hostname: string) {
    const row = (next.bindings ?? next.surfaces ?? []).find((item) => item.hostname === hostname);
    if (row?.mode === "auto" && row.status === "pending") {
      ownIssues.current.add(row.hostname);
      toast.info(t("settingsSsl.toasts.stillApplying"));
    } else if (row?.status === "active") {
      announceIssued(next, hostname);
      followPanelLock(next, hostname);
    } else if (row?.mode === "auto" && row.status === "error") {
      toast.error(t("settingsSsl.toasts.applyFailed"), { description: t(`settingsSsl.progress.reason.${issueReason(row)}`) });
    }
  }

  async function recoverAfterDroppedIssue(hostname: string): Promise<boolean> {
    for (const delay of [1500, 3000, 5000]) {
      await new Promise((resolve) => window.setTimeout(resolve, delay));
      try {
        const latest = await settingsApi.ssl();
        applyRead(latest);
        const row = (latest.bindings ?? latest.surfaces ?? []).find((item) => item.hostname === hostname);
        if (row?.status === "active") {
          setValidated(false);
      setDraft((prev) => ({ ...emptyDraft(), target: prev.target, mode: prev.mode }));
          toast.success(t("settingsSsl.toasts.recovered"));
          announceIssued(latest, hostname);
          followPanelLock(latest, hostname);
          return true;
        }
        if (row?.status === "error") {
          handleIssueState(latest, hostname);
          return true;
        }
        if (row?.status === "pending") {
          handleIssueState(latest, hostname);
          return true;
        }
      } catch {
      }
    }
    return false;
  }

  const [validated, setValidated] = useState(false);
  const hostname = draft.hostname.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0].replace(/\.$/, "");
  const invalidHostname = !hostname || /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const certificatePath = draft.certificatePath.trim();
  const privateKeyPath = draft.privateKeyPath.trim();
  const invalidCertificate = draft.mode === "manual" && !isAbsoluteFilePath(certificatePath);
  const invalidKey = draft.mode === "manual" && !isAbsoluteFilePath(privateKeyPath);

  async function issue() {
    setValidated(true);
    if (invalidHostname || invalidCertificate || invalidKey) return;
    const { surface, reseller_id } = parseTarget(draft.target);
    if (resellerNeedsPort) {
      toast.error(t("settingsSsl.resellerNeedPort"));
      return;
    }
    setBusy("issue");
    try {
      const next = await settingsApi.issueSsl({
        hostname,
        surface,
        reseller_id,
        mode: draft.mode,
        acme_email: email.trim() || undefined,
        ...(draft.mode === "manual" ? { certificate_path: certificatePath, private_key_path: privateKeyPath } : {}),
      });
      applyRead(next);
      setDraft((prev) => ({ ...emptyDraft(), target: prev.target, mode: prev.mode }));
      handleIssueState(next, hostname);
    } catch (err) {
      if (err instanceof ApiError && err.status === 0) {
        if (await recoverAfterDroppedIssue(hostname)) return;
      } else if (draft.mode === "auto") {
        try {
          const latest = await settingsApi.ssl();
          const failed = (latest.bindings ?? latest.surfaces ?? []).find((row) => row.hostname === hostname && row.status === "error" && row.mode === "auto");
          if (failed) {
            setData(latest);
            handleIssueState(latest, hostname);
            return;
          }
        } catch {
        }
      }
      toast.error(err instanceof ApiError ? err.message : t("settingsSsl.toasts.applyFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function disableBinding(row: SslBindingRead) {
    setBusy(row.id);
    try {
      applyRead(await settingsApi.disableSslBinding(row.id));
      toast.success(t("settingsSsl.toasts.disabled"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsSsl.toasts.disableFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function makePrimary(row: SslBindingRead) {
    setBusy(row.id);
    try {
      applyRead(await settingsApi.setSslPrimary(row.id));
      toast.success(t("settingsSsl.toasts.primary"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsSsl.toasts.primaryFailed"));
    } finally {
      setBusy(null);
    }
  }

  if (loadError && !data) {
    return <ErrorState message={t("settingsSsl.loadError")} onRetry={reload} />;
  }

  const bindings = data?.bindings ?? data?.surfaces ?? [];

  return (
    <div className="min-w-0 space-y-4">
      <p className="text-sm text-muted-foreground">{t("settingsSsl.description")}</p>
      <p className="text-sm text-muted-foreground">{t("settingsSsl.lockHint")}</p>
      {data && !data.host_available ? (
        <p className="text-sm text-warning">{t("settingsSsl.hostUnavailable")}</p>
      ) : null}

      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("settingsSsl.addTitle")}</CardTitle>
          <CardDescription>{t("settingsSsl.addHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid min-w-0 gap-3 sm:grid-cols-2">
            <div className="min-w-0 space-y-1">
              <Label htmlFor="sslHostname">{t("settingsSsl.hostname")}</Label>
              <Input
                id="sslHostname"
                aria-invalid={validated && invalidHostname}
                aria-describedby={validated && invalidHostname ? "sslHostname-error" : undefined}
                value={draft.hostname}
                disabled={!canWrite || busy !== null}
                onChange={(e) => setDraft((prev) => ({ ...prev, hostname: e.target.value }))}
                placeholder="panel.example.com"
                dir="ltr"
                className="font-mono text-sm"
              />
                {validated && invalidHostname ? <p id="sslHostname-error" role="alert" className="text-xs text-destructive">{t("settingsSsl.validation.hostname")}</p> : null}
            </div>
            <div className="min-w-0 space-y-1">
              <Label>{t("settingsSsl.target")}</Label>
              <DropdownSelect
                value={draft.target}
                onValueChange={(value) => setDraft((prev) => ({ ...prev, target: value }))}
                options={targetOptions}
                disabled={!canWrite || busy !== null}
              />
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="sslEmail">{t("settingsSsl.acmeEmail")}</Label>
            <Input
              id="sslEmail"
              value={email}
              disabled={!canWrite || busy !== null}
              onChange={(e) => setEmail(e.target.value)}
              placeholder={t("settingsSsl.acmeEmailPlaceholder")}
            />
            <p className="text-xs text-muted-foreground">{t("settingsSsl.acmeEmailHint")}</p>
          </div>
          <div className="space-y-1">
            <Label>{t("settingsSsl.mode")}</Label>
            <DropdownSelect
              value={draft.mode}
              onValueChange={(value) => setDraft((prev) => ({ ...prev, mode: value }))}
              options={[
                { value: "auto", label: t("settingsSsl.modeAuto") },
                { value: "manual", label: t("settingsSsl.modeManual") },
              ]}
              disabled={!canWrite || busy !== null}
            />
            <p className="text-xs text-muted-foreground">
              {draft.mode === "auto" ? t("settingsSsl.modeAutoHint") : t("settingsSsl.modeManualHint")}
            </p>
          </div>
          {draft.mode === "manual" ? (
            <div className="grid min-w-0 gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-1">
                <Label htmlFor="sslCertPath">{t("settingsSsl.certificatePath")}</Label>
                <Input
                  id="sslCertPath"
                aria-invalid={validated && invalidCertificate}
                aria-describedby={validated && invalidCertificate ? "sslCertPath-error" : undefined}
                  placeholder="/root/cert.crt"
                  autoComplete="off"
                  spellCheck={false}
                  required
                  value={draft.certificatePath}
                  disabled={!canWrite || busy !== null}
                  onChange={(e) => setDraft((prev) => ({ ...prev, certificatePath: e.target.value }))}
                  dir="ltr"
                  className="font-mono text-sm"
                />
                {validated && invalidCertificate ? <p id="sslCertPath-error" role="alert" className="text-xs text-destructive">{t("settingsSsl.validation.certificatePath")}</p> : null}
              </div>
              <div className="min-w-0 space-y-1">
                <Label htmlFor="sslKeyPath">{t("settingsSsl.privateKeyPath")}</Label>
                <Input
                  id="sslKeyPath"
                aria-invalid={validated && invalidKey}
                aria-describedby={validated && invalidKey ? "sslKeyPath-error" : undefined}
                  placeholder="/root/private.key"
                  autoComplete="off"
                  spellCheck={false}
                  required
                  value={draft.privateKeyPath}
                  disabled={!canWrite || busy !== null}
                  onChange={(e) => setDraft((prev) => ({ ...prev, privateKeyPath: e.target.value }))}
                  dir="ltr"
                  className="font-mono text-sm"
                />
                {validated && invalidKey ? <p id="sslKeyPath-error" role="alert" className="text-xs text-destructive">{t("settingsSsl.validation.privateKeyPath")}</p> : null}
              </div>
            </div>
          ) : null}
          <p className="text-xs text-muted-foreground">{t("settingsSsl.applyLockWarning")}</p>
          {resellerNeedsPort ? (
            <p className="text-xs text-warning">{t("settingsSsl.resellerNeedPort")}</p>
          ) : null}
          {canWrite ? (
            <Button
              className="w-full sm:w-auto"
              onClick={() => void issue()}
              disabled={busy !== null || loading || resellerNeedsPort}
            >
              {busy === "issue" ? t("settingsSsl.applying") : t("settingsSsl.apply")}
            </Button>
          ) : null}
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("settingsSsl.listTitle")}</CardTitle>
          <CardDescription>{t("settingsSsl.listHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {bindings.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("settingsSsl.listEmpty")}</p>
          ) : (
            bindings.map((row) => {
              const stage = row.mode === "auto" ? issueStage(row) : null;
              const verificationLink = row.status === "pending" && pollUnavailable ? issueCheckURL(row, data) : "";
              return (
                <div key={row.id} className="min-w-0 space-y-2 rounded-lg border border-border/60 p-3">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <p className="min-w-0 break-all font-medium font-mono text-sm" dir="ltr">
                      {row.hostname}
                    </p>
                    <Badge variant={statusVariant(row.status)}>{t(STATUS_LABEL[row.status])}</Badge>
                    {row.is_primary ? <Badge variant="muted">{t("settingsSsl.primary")}</Badge> : null}
                  </div>
                  <p className="break-words text-sm text-muted-foreground">
                    {formatTargetLabel(
                      t,
                      row.surface,
                      row.reseller_id ?? 0,
                      (data?.targets ?? []).find(
                        (item) => item.surface === row.surface && item.reseller_id === (row.reseller_id ?? 0),
                      )?.username,
                    )}
                  </p>
                  {row.public_url ? (
                    <p className="break-all text-sm" dir="ltr">
                      {t("settingsSsl.publicUrl")}: {row.public_url}
                    </p>
                  ) : null}
                  {row.expires_at ? (
                    <p className="text-xs text-muted-foreground">
                      {t("settingsSsl.expires")}: {formatDate(row.expires_at)}
                    </p>
                  ) : null}
                  {row.mode === "auto" && row.status === "pending" && stage ? (
                    <p role="status" className="break-words text-sm text-muted-foreground">
                      {t(`settingsSsl.progress.stage.${stage}`)}
                    </p>
                  ) : null}
                  {row.mode === "auto" && row.status === "pending" && pollUnavailable ? (
                    <p role="status" className="break-words text-sm text-warning">
                      {t("settingsSsl.progress.connectionLost")}
                      {verificationLink ? (
                        <a className="ms-2 underline" href={verificationLink} target="_blank" rel="noopener noreferrer">
                          {t("settingsSsl.progress.checkHTTPS")}
                        </a>
                      ) : null}
                    </p>
                  ) : null}
                  {row.mode === "auto" && row.status === "error" ? (
                    <div className="break-words text-sm text-destructive">
                      {stage ? <p>{t("settingsSsl.progress.failedAt", { stage: t(`settingsSsl.progress.stage.${stage}`) })}</p> : null}
                      <p>{t(`settingsSsl.progress.reason.${issueReason(row)}`)}</p>
                    </div>
                  ) : row.last_error ? (
                    <p className="break-words text-sm text-destructive">{row.last_error}</p>
                  ) : null}
                  {row.dns_warning ? (
                    <p className="break-words text-sm text-warning">{row.dns_warning}</p>
                  ) : null}
                  {canWrite ? (
                    <div className="flex flex-wrap gap-2">
                      {!row.is_primary && row.status === "active" ? (
                        <Button
                          variant="outline"
                          size="sm"
                          className="w-full sm:w-auto"
                          disabled={busy !== null}
                          onClick={() => void makePrimary(row)}
                        >
                          {t("settingsSsl.makePrimary")}
                        </Button>
                      ) : null}
                      <Button
                        variant="destructive"
                        size="sm"
                        className="w-full sm:w-auto"
                        disabled={busy !== null}
                        onClick={() => setPendingRemove(row)}
                      >
                        {busy === row.id ? t("settingsSsl.applying") : t("settingsSsl.disable")}
                      </Button>
                    </div>
                  ) : null}
                </div>
              );
            })
          )}
        </CardContent>
      </Card>

      <AlertDialog open={pendingRemove != null} onOpenChange={(open) => !open && setPendingRemove(null)}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle className="break-all">
              {t("settingsSsl.removeTitle", { hostname: pendingRemove?.hostname ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("settingsSsl.removeDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => pendingRemove && void disableBinding(pendingRemove).then(() => setPendingRemove(null))}
            >
              {t("settingsSsl.removeConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
