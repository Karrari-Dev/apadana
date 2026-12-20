"use client";

import { useEffect, useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Loader2 } from "lucide-react";
import { toast } from "sonner";
import shellStyles from "@/components/layout/panel-shell.module.css";
import { ApiError } from "@/lib/api/client";
import { settingsApi } from "@/lib/api/endpoints";
import { usePanelSettings } from "@/hooks/use-panel-settings";
import { usePanelPrefix } from "@/components/providers/panel-prefix-provider";
import {
  buildPanelOrigin,
  buildPanelPath,
  currentBrowserPort,
  waitForPanelPath,
} from "@/lib/wait-for-ui";
import { writeCachedPanelPrefix, normalizePanelPrefix } from "@/lib/panel-path";
import { panelAuth } from "@/lib/auth/session";
import { setSuppressLoginRedirect } from "@/lib/suppress-login-redirect";
import { readPendingRebindLogin, clearPendingRebindLogin } from "@/lib/panel-rebind";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { DropdownSelect } from "@/components/ui/dropdown-select";
import { Separator } from "@/components/ui/separator";
import {
  numberInputRegisterOptions,
  portFieldChanged,
  trimmedFieldEqual,
} from "@/lib/settings-form-dirty";
import {
  isBrowserBlockedPort,
} from "@/lib/browser-blocked-ports";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { useDisplayTime } from "@/components/providers/display-time-provider";
import { formatInstant, setDisplayPrefs, type DisplayCalendar, type DisplayTimezone } from "@/lib/display-time";
import type { Locale } from "@/lib/i18n";
import { canWriteSettings } from "@/lib/permissions";

const RESERVED_PANEL_PATHS = new Set([
  "api",
  "sub",
  "login",
  "setup",
  "dashboard",
  "users",
  "sessions",
  "nodes",
  "traffic",
  "audit",
  "settings",
  "logs",
  "resellers",
  "api-docs",
  "api-keys",
  "_next",
  "favicon",
  "static",
]);

function normalizePathInput(value: string): string {
  return value.trim().replace(/^\/+|\/+$/g, "").toLowerCase();
}

function buildGeneralSettingsSchema(v: {
  serverAddress: string;
  portInt: string;
  portMin: string;
  portMax: string;
  portReserved: string;
  portBrowserBlocked: string;
  pathPattern: string;
  pathReserved: string;
}) {
  const serverAddressSchema = z
    .string()
    .max(255)
    .refine(
      (value) => {
        const trimmed = value.trim();
        if (!trimmed) return true;
        if (/^(\d{1,3}\.){3}\d{1,3}$/.test(trimmed)) return true;
        return /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/.test(
          trimmed,
        );
      },
      { message: v.serverAddress },
    );

  return z.object({
    serverAddress: serverAddressSchema,
    panelPort: z.coerce
      .number()
      .int(v.portInt)
      .min(1024, v.portMin)
      .max(65535, v.portMax)
      .refine((port) => ![8000, 8090, 3306, 6379, 53].includes(port), {
        message: v.portReserved,
      })
      .refine((port) => !isBrowserBlockedPort(port), {
        message: v.portBrowserBlocked,
      }),
    pathPrefix: z
      .string()
      .refine((value) => {
        const normalized = normalizePathInput(value);
        return !normalized || /^[a-z][a-z0-9_-]{2,31}$/.test(normalized);
      }, {
        message: v.pathPattern,
      })
      .refine((value) => {
        const normalized = normalizePathInput(value);
        return !normalized || !RESERVED_PANEL_PATHS.has(normalized);
      }, {
        message: v.pathReserved,
      }),
  });
}

type GeneralSettingsValues = z.infer<ReturnType<typeof buildGeneralSettingsSchema>>;

type ApplyingState =
  | null
  | { kind: "port"; port: number; url: string }
  | { kind: "path"; url: string };

function savedPanelPort(saved?: number): number {
  const browser = currentBrowserPort();
  if (Number.isInteger(browser) && browser >= 1 && browser <= 65535 && browser !== 3000) {
    return browser;
  }
  if (typeof saved === "number" && Number.isInteger(saved) && saved >= 1 && saved <= 65535) {
    return saved;
  }
  return browser;
}

function LanguageCard() {
  const { locale, setLocale, t } = useI18n();
  const canWrite = canWriteSettings(useAdminSession()?.permissions);
  const queryClient = useQueryClient();

  async function onLocaleChange(value: string) {
    const next = value as Locale;
    setLocale(next);
    if (!canWrite) return;
    try {
      await settingsApi.updateDefaultLocale({ default_locale: next });
      await queryClient.invalidateQueries({ queryKey: ["settings", "panel"] });
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("errors.unknown"));
    }
  }

  return (
    <Card className="enterprise-card overflow-visible">
      <CardHeader className="pb-3">
        <CardTitle className="text-base">{t("settings.language")}</CardTitle>
        <CardDescription>{t("settings.languageHint")}</CardDescription>
      </CardHeader>
      <CardContent className="overflow-visible">
        <div className="max-w-sm">
          <DropdownSelect
            aria-label={t("settings.language")}
            value={locale}
            onValueChange={(value) => void onLocaleChange(value)}
            options={[
              { value: "fa", label: t("settings.languageFa") },
              { value: "en", label: t("settings.languageEn") },
            ]}
          />
        </div>
      </CardContent>
    </Card>
  );
}

function DateTimeCard() {
  const { t } = useI18n();
  const prefs = useDisplayTime();
  const canWrite = canWriteSettings(useAdminSession()?.permissions);
  const queryClient = useQueryClient();
  const calendar = prefs.calendar;
  const timezone = prefs.timezone;
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  async function persist(next: { calendar: DisplayCalendar; timezone: DisplayTimezone }) {
    const previous = { calendar, timezone };
    setDisplayPrefs({ calendar: next.calendar, timezone: next.timezone });
    queryClient.setQueryData(["settings", "display-time"], (old: unknown) => ({
      ...(old && typeof old === "object" ? old : { path_prefix: "" }),
      display_calendar: next.calendar,
      display_timezone: next.timezone,
    }));
    queryClient.setQueryData(["settings", "panel"], (old: unknown) => {
      if (!old || typeof old !== "object") return old;
      return { ...old, display_calendar: next.calendar, display_timezone: next.timezone };
    });
    if (!canWrite) return;
    try {
      await settingsApi.updateDisplayTime({
        display_calendar: next.calendar,
        display_timezone: next.timezone,
      });
      await queryClient.invalidateQueries({ queryKey: ["settings", "panel"] });
      await queryClient.invalidateQueries({ queryKey: ["settings", "display-time"] });
    } catch (err) {
      setDisplayPrefs({ calendar: previous.calendar, timezone: previous.timezone });
      queryClient.setQueryData(["settings", "display-time"], (old: unknown) => ({
        ...(old && typeof old === "object" ? old : { path_prefix: "" }),
        display_calendar: previous.calendar,
        display_timezone: previous.timezone,
      }));
      queryClient.setQueryData(["settings", "panel"], (old: unknown) => {
        if (!old || typeof old !== "object") return old;
        return { ...old, display_calendar: previous.calendar, display_timezone: previous.timezone };
      });
      toast.error(err instanceof ApiError ? err.message : t("errors.unknown"));
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <p className="text-sm font-medium">{t("settings.dateTime")}</p>
        <p className="mt-1 text-xs text-muted-foreground">{t("settings.dateTimeHint")}</p>
      </div>
      <div className="grid max-w-lg gap-4 overflow-visible sm:grid-cols-2">
        <div className="space-y-2">
          <Label>{t("settings.calendar")}</Label>
          <DropdownSelect
            aria-label={t("settings.calendar")}
            value={calendar}
            disabled={!canWrite}
            onValueChange={(value) =>
              void persist({ calendar: value as DisplayCalendar, timezone })
            }
            options={[
              { value: "jalali", label: t("settings.calendarJalali") },
              { value: "gregorian", label: t("settings.calendarGregorian") },
            ]}
          />
        </div>
        <div className="space-y-2">
          <Label>{t("settings.timezone")}</Label>
          <DropdownSelect
            aria-label={t("settings.timezone")}
            value={timezone}
            disabled={!canWrite}
            onValueChange={(value) =>
              void persist({ calendar, timezone: value as DisplayTimezone })
            }
            options={[
              { value: "asia_tehran", label: t("settings.timezoneTehran") },
              { value: "utc", label: t("settings.timezoneUtc") },
            ]}
          />
        </div>
        <div className="space-y-1 sm:col-span-2">
          <p className="text-xs text-muted-foreground">{t("settings.dateTimeNow")}</p>
          <p className="liquid-field px-[15px] py-2.5 text-sm font-medium tabular-nums">
            {formatInstant(now.toISOString(), { prefs })}
          </p>
        </div>
      </div>
    </div>
  );
}

export function SettingsGeneralPanel({
  onPanelPortChange,
}: {
  onPanelPortChange?: (port: number) => void;
}) {
  const { setPrefix } = usePanelPrefix();
  const queryClient = useQueryClient();
  const { t } = useI18n();
  const canWrite = canWriteSettings(useAdminSession()?.permissions);
  const panelSettings = usePanelSettings();
  const initialLoading = panelSettings.isLoading;
  const [saving, setSaving] = useState(false);
  const [applying, setApplying] = useState<ApplyingState>(null);
  const formLocked = !canWrite || saving || initialLoading || applying !== null;
  const [detectedServerAddress, setDetectedServerAddress] = useState("");

  const generalSettingsSchema = useMemo(
    () =>
      buildGeneralSettingsSchema({
        serverAddress: t("settingsGeneral.validation.serverAddress"),
        portInt: t("settingsGeneral.validation.portInt"),
        portMin: t("settingsGeneral.validation.portMin"),
        portMax: t("settingsGeneral.validation.portMax"),
        portReserved: t("settingsGeneral.validation.portReserved"),
        portBrowserBlocked: t("settingsGeneral.validation.portBrowserBlocked"),
        pathPattern: t("settingsGeneral.validation.pathPattern"),
        pathReserved: t("settingsGeneral.validation.pathReserved"),
      }),
    [t],
  );

  const form = useForm<GeneralSettingsValues>({
    resolver: zodResolver(generalSettingsSchema),
    defaultValues: {
      serverAddress: "",
      panelPort: savedPanelPort(panelSettings.data?.ui_port),
      pathPrefix: "",
    },
  });

  const { defaultValues } = form.formState;
  const watched = form.watch();
  const baseline = defaultValues as GeneralSettingsValues;
  const hasUnsavedChanges =
    !trimmedFieldEqual(watched.serverAddress, baseline.serverAddress) ||
    portFieldChanged(watched.panelPort, baseline.panelPort) ||
    normalizePathInput(watched.pathPrefix || "") !== normalizePathInput(baseline.pathPrefix || "");

  const loginPreview = useMemo(() => {
    const path = normalizePathInput(watched.pathPrefix || "");
    const port = Number(watched.panelPort) || savedPanelPort(panelSettings.data?.ui_port);
    const origin = buildPanelOrigin(port);
    return path ? `${origin}/${path}/login/` : `${origin}/login/`;
  }, [panelSettings.data?.ui_port, watched.pathPrefix, watched.panelPort]);

  useEffect(() => {
    const data = panelSettings.data;
    if (!data) return;
    setPrefix(data.path_prefix);
    form.reset({
      serverAddress: data.server_address ?? "",
      panelPort: savedPanelPort(data.ui_port),
      pathPrefix: data.path_prefix,
    });
    setDetectedServerAddress(data.detected_server_address ?? "");
    onPanelPortChange?.(savedPanelPort(data.ui_port));
  }, [form, onPanelPortChange, panelSettings.data, setPrefix]);

  async function savePathPrefix(pathPrefix: string): Promise<string> {
    try {
      const result = await settingsApi.updatePanelPath({ path_prefix: pathPrefix }, 12_000);
      return result.path_prefix;
    } catch (err) {
      if (err instanceof ApiError && err.status === 0) {
        return normalizePanelPrefix(pathPrefix);
      }
      throw err;
    }
  }

  async function savePortChange(
    port: number,
    pathPrefix: string,
    baseline: GeneralSettingsValues,
  ): Promise<boolean> {
    const newPort = Number(port);
    const finalUrl = `${buildPanelOrigin(newPort)}${buildPanelPath(pathPrefix, "/settings")}`;
    setApplying({ kind: "port", port: newPort, url: finalUrl });
    try {
      await settingsApi.updatePanelPort({ ui_port: newPort }, 8_000);
    } catch (err) {
      setApplying(null);
      clearPendingRebindLogin();
      const message = err instanceof ApiError ? err.message : "";
      toast.error(message || t("settingsGeneral.toasts.saveFailed"));
      form.reset(baseline);
      return false;
    }
    sessionStorage.setItem("apadana_port_pending", String(newPort));
    window.location.replace(finalUrl);
    return true;
  }

  async function onSave(values: GeneralSettingsValues) {
    const baseline = form.formState.defaultValues as GeneralSettingsValues;
    const serverAddress = values.serverAddress.trim();
    const pathPrefix = normalizePathInput(values.pathPrefix);
    const addressChanged = !trimmedFieldEqual(serverAddress, baseline.serverAddress);
    const portChanged = portFieldChanged(values.panelPort, baseline.panelPort);
    const pathChanged = pathPrefix !== normalizePathInput(baseline.pathPrefix || "");

    if (!addressChanged && !portChanged && !pathChanged) {
      return;
    }

    const subscriptionPort = panelSettings.data?.subscription_ui_port;
    if (portChanged && subscriptionPort != null && Number(values.panelPort) === subscriptionPort) {
      form.setError("panelPort", { message: t("errors.portNumberUsed", { port: subscriptionPort }) });
      return;
    }

    if (pathChanged && panelSettings.data?.subscription_path_prefix) {
      const subPath = panelSettings.data.subscription_path_prefix.trim().toLowerCase();
      if (pathPrefix.toLowerCase() === subPath) {
        form.setError("pathPrefix", {
          message: t("settingsGeneral.errors.pathMatchesSubscription"),
        });
        return;
      }
    }

    setSaving(true);
    try {
      let latestAddress = serverAddress;
      let latestPath = pathPrefix;
      const latestPort = values.panelPort;

      if (addressChanged) {
        const result = await settingsApi.updateServerAddress({ server_address: serverAddress });
        latestAddress = result.server_address ?? "";
      }

      if (pathChanged) {
        latestPath = await savePathPrefix(pathPrefix);
        writeCachedPanelPrefix(latestPath);
        if (!portChanged) {
          const targetPath = buildPanelPath(latestPath, "/settings");
          const targetUrl = `${window.location.origin}${targetPath}`;
          setApplying({ kind: "path", url: targetUrl });
          const ready = await waitForPanelPath(targetUrl, 3_000, 100);
          if (ready) {
            if (window.location.pathname.replace(/\/+$/, "") !== targetPath.replace(/\/+$/, "")) {
              window.location.assign(targetUrl);
              return;
            }
            setPrefix(latestPath);
            setApplying(null);
          } else {
            setApplying(null);
            toast.error(t("settingsGeneral.toasts.pathSavedLoginNotReady"), {
              description: targetUrl,
              duration: 12_000,
            });
            return;
          }
        } else {
          setPrefix(latestPath);
        }
      }

      if (portChanged) {
        setSaving(false);
        await savePortChange(Number(latestPort), latestPath, {
          serverAddress: latestAddress,
          panelPort: baseline.panelPort ?? savedPanelPort(panelSettings.data?.ui_port),
          pathPrefix: latestPath,
        });
        return;
      }

      form.reset({
        serverAddress: latestAddress,
        panelPort: latestPort,
        pathPrefix: latestPath,
      });

      if (pathChanged) {
        void queryClient.invalidateQueries({ queryKey: ["settings", "panel"] });
        toast.success(t("settingsGeneral.toasts.pathSaved"), {
          description: t("settingsGeneral.toasts.pathSavedLoginUrl", {
            path: buildPanelPath(latestPath, "/login"),
          }),
          duration: 10_000,
        });
        return;
      }

      void queryClient.invalidateQueries({ queryKey: ["settings", "panel"] });
      toast.success(t("settingsGeneral.saved"));
    } catch (err) {
      const pendingLogin = readPendingRebindLogin();
      if (pendingLogin && err instanceof ApiError && err.status === 0) {
        panelAuth.logout();
        window.location.replace(pendingLogin);
        return;
      }
      setSuppressLoginRedirect(false);
      setApplying(null);
      toast.error(err instanceof ApiError ? err.message : t("settingsGeneral.toasts.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4">
      {applying ? (
        <div
          role="alertdialog"
          aria-live="assertive"
          aria-busy="true"
          aria-label={
            applying.kind === "port"
              ? t("settingsGeneral.applyingPort")
              : t("settingsGeneral.applyingPath")
          }
          className="fixed inset-0 z-[20000] flex items-center justify-center bg-black/40 px-4"
        >
          <div className={`glass-popover apd-neo-tokens ${shellStyles.dialog} w-full max-w-md px-6 py-8 text-center`}>
            <p className="mb-4 text-xs font-semibold tracking-[0.14em] text-muted-foreground">APADANA</p>
            <Loader2 className="mx-auto mb-4 h-8 w-8 animate-spin text-[var(--panel-red)]" />
            <h2 className="text-lg font-semibold text-foreground">
              {applying.kind === "port"
                ? t("settingsGeneral.applyingPort")
                : t("settingsGeneral.applyingPath")}
            </h2>
            <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
              {applying.kind === "port"
                ? t("settingsGeneral.applyingPortDesc", { port: applying.port })
                : t("settingsGeneral.applyingPathDesc")}
            </p>
            <p
              dir="ltr"
              className="mt-4 break-all rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-2 font-mono text-xs text-foreground shadow-[var(--apd-neo-field-inset)]"
            >
              {applying.url}
            </p>
          </div>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-[14px] bg-[var(--apd-neo-surface)] px-4 py-3 shadow-[var(--apd-neo-field-inset)]">
        <p className="text-sm text-muted-foreground">
          {hasUnsavedChanges
            ? t("settingsGeneral.unsavedChanges")
            : t("settingsGeneral.formHint")}
        </p>
        <Button
          type="submit"
          form="settings-general-form"
          disabled={!hasUnsavedChanges || formLocked}
          className="shrink-0"
        >
          {!canWrite
            ? t("settingsGeneral.readOnly")
            : saving
              ? t("settingsGeneral.saving")
              : t("settingsGeneral.saveGeneral")}
        </Button>
      </div>

      <Card className="enterprise-card overflow-visible">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settingsGeneral.title")}</CardTitle>
          <CardDescription>{t("settingsGeneral.description")}</CardDescription>
        </CardHeader>
        <CardContent className="max-w-lg space-y-5">
          <form
            id="settings-general-form"
            onSubmit={form.handleSubmit(onSave)}
            className="space-y-5"
          >
            <div className="space-y-2">
              <Label htmlFor="serverAddress">{t("settingsGeneral.serverAddress")}</Label>
              <Input
                id="serverAddress"
                placeholder="vpn.example.com"
                autoComplete="off"
                spellCheck={false}
                disabled={formLocked}
                {...form.register("serverAddress")}
              />
              {form.formState.errors.serverAddress && (
                <p className="text-xs text-destructive">
                  {form.formState.errors.serverAddress.message}
                </p>
              )}
              <p className="text-xs text-muted-foreground">
                {t("settingsGeneral.hints.serverAddress")}
                {detectedServerAddress ? (
                  <>
                    {" "}
                    {t("settingsGeneral.hints.serverAddressDetected")}{" "}
                    <span className="font-mono">{detectedServerAddress}</span>
                  </>
                ) : null}
              </p>
            </div>

            <Separator />

            <div className="space-y-2">
              <Label htmlFor="panelPort">{t("settingsGeneral.panelPort")}</Label>
              <Input
                id="panelPort"
                type="number"
                min={1024}
                max={65535}
                autoComplete="off"
                disabled={formLocked}
                {...form.register("panelPort", numberInputRegisterOptions)}
              />
              {form.formState.errors.panelPort && (
                <p className="text-xs text-destructive">{form.formState.errors.panelPort.message}</p>
              )}
              <p className="text-xs text-muted-foreground">{t("settingsGeneral.hints.panelPort")}</p>
            </div>

            <Separator />

            <div className="space-y-2">
              <Label htmlFor="pathPrefix">{t("settingsGeneral.pathPrefix")}</Label>
              <div className="flex items-center gap-2">
                <span className="text-sm text-muted-foreground">/</span>
                <Input
                  id="pathPrefix"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={formLocked}
                  {...form.register("pathPrefix")}
                />
              </div>
              {form.formState.errors.pathPrefix && (
                <p className="text-xs text-destructive">{form.formState.errors.pathPrefix.message}</p>
              )}
              <p className="text-xs text-muted-foreground">{t("settingsGeneral.hints.pathPrefix")}</p>
              <p className="break-all font-mono text-xs text-foreground/80">{loginPreview}</p>
            </div>
          </form>

          <Separator />

          <DateTimeCard />
        </CardContent>
      </Card>

      <LanguageCard />
    </div>
  );
}
