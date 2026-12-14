"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { toast } from "sonner";
import { ApiError, portErrorMessage } from "@/lib/api/client";
import { settingsApi } from "@/lib/api/endpoints";
import { usePanelSettings } from "@/hooks/use-panel-settings";
import {
  numberInputRegisterOptions,
  portFieldChanged,
  trimmedFieldEqual,
} from "@/lib/settings-form-dirty";
import { PROTOCOL_SETTINGS_TIMEOUT_MS } from "@/lib/api/timeout";
import { syncSubscriptionSettingsCache } from "@/lib/subscription-path";
import { isSubscriptionLinkQueryKey } from "@/lib/subscription-link-query";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { isBrowserBlockedPort } from "@/lib/browser-blocked-ports";
import { canWriteSettings } from "@/lib/permissions";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

function buildSubscriptionSettingsSchema(v: {
  serverAddress: string;
  portInt: string;
  portMin: string;
  portMax: string;
  portReserved: string;
  portBrowserBlocked: string;
  pathPattern: string;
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
    subscriptionServerAddress: serverAddressSchema,
    subscriptionPort: z.coerce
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
    subscriptionPath: z
      .string()
      .max(32)
      .refine((value) => /^[a-z][a-z0-9_-]{2,31}$/.test(value), {
        message: v.pathPattern,
      }),
  });
}

type SubscriptionSettingsValues = z.infer<ReturnType<typeof buildSubscriptionSettingsSchema>>;

export function SettingsSubscriptionPanel({ panelPort }: { panelPort: number }) {
  const queryClient = useQueryClient();
  const { t } = useI18n();
  const canWrite = canWriteSettings(useAdminSession()?.permissions);
  const panelSettings = usePanelSettings();
  const initialLoading = panelSettings.isLoading;
  const [saving, setSaving] = useState(false);
  const watchedApply = useRef<string | null>(null);
  const apply = panelSettings.data?.subscription_port_apply;
  const portFailure = portErrorMessage(apply?.reason ?? "") ?? t("settingsSubscription.portApplyFailed");
  const needsRetry = apply?.phase === "failed" || apply?.phase === "unknown";
  const applyPending = ["pending", "published", "applying"].includes(apply?.phase ?? "");

  const applyId = apply?.id;
  const applyPhase = apply?.phase;
  const applyTarget = apply?.target_port;
  const listeningPort = panelSettings.data?.subscription_ui_port;
  useEffect(() => {
    if (applyId == null || applyPhase == null) return;
    const pending = ["pending", "published", "applying"].includes(applyPhase);
    if (pending) {
      watchedApply.current = applyId;
    } else if (watchedApply.current === applyId) {
      watchedApply.current = null;
      if (applyPhase === "applied") {
        toast.success(t("settingsSubscription.toasts.savedPortListening"));
      } else if (applyPhase === "failed" || applyPhase === "unknown") {
        toast.error(t("settingsSubscription.portApplyFailed"));
      }
      void queryClient.invalidateQueries({
        predicate: (q) => isSubscriptionLinkQueryKey(q.queryKey), refetchType: "all",
      });
    }
    const recovering = (applyPhase === "failed" || applyPhase === "unknown")
      && applyTarget === listeningPort;
    if (!pending && !recovering) return;
    const timer = setInterval(() => {
      void queryClient.invalidateQueries({ queryKey: ["settings", "panel"] });
    }, pending ? 1500 : 5000);
    return () => clearInterval(timer);
  }, [applyId, applyPhase, applyTarget, listeningPort, queryClient, t]);
  const formLocked = !canWrite || initialLoading || saving;
  const [detectedServerAddress, setDetectedServerAddress] = useState("");

  const subscriptionSettingsSchema = useMemo(
    () =>
      buildSubscriptionSettingsSchema({
        serverAddress: t("settingsGeneral.validation.serverAddress"),
        portInt: t("settingsGeneral.validation.portInt"),
        portMin: t("settingsGeneral.validation.portMin"),
        portMax: t("settingsGeneral.validation.portMax"),
        portReserved: t("settingsGeneral.validation.portReserved"),
        portBrowserBlocked: t("settingsGeneral.validation.portBrowserBlocked"),
        pathPattern: t("settingsGeneral.validation.pathPattern"),
      }),
    [t],
  );

  const form = useForm<SubscriptionSettingsValues>({
    resolver: zodResolver(subscriptionSettingsSchema),
    defaultValues: {
      subscriptionServerAddress: "",
      subscriptionPort: 5668,
      subscriptionPath: "sub",
    },
  });

  const { defaultValues } = form.formState;
  const watched = form.watch();
  const baseline = defaultValues as SubscriptionSettingsValues;
  const hasUnsavedChanges =
    !trimmedFieldEqual(watched.subscriptionServerAddress, baseline.subscriptionServerAddress) ||
    portFieldChanged(watched.subscriptionPort, baseline.subscriptionPort) ||
    !trimmedFieldEqual(watched.subscriptionPath, baseline.subscriptionPath);
  const watchPort = form.watch("subscriptionPort");
  const watchPath = form.watch("subscriptionPath");
  const watchServerAddress = form.watch("subscriptionServerAddress");

  const previewUrl = useMemo(() => {
    if (!hasUnsavedChanges && panelSettings.data?.subscription_link_example) {
      return panelSettings.data.subscription_link_example;
    }
    const configured = watchServerAddress.trim();
    const host =
      configured ||
      detectedServerAddress ||
      (typeof window !== "undefined" ? window.location.hostname : "server");
    const path = watchPath.trim().replace(/^\/+|\/+$/g, "") || "sub";
    const port = Number(watchPort);
    const saved = panelSettings.data?.subscription_link_example || "";
    const useHttps = port === 443 || saved.startsWith("https://");
    if (port === 443 || port === 80) {
      return `${useHttps && port !== 80 ? "https" : "http"}://${host}/${path}/<token>`;
    }
    return `${useHttps ? "https" : "http"}://${host}:${port}/${path}/<token>`;
  }, [
    hasUnsavedChanges,
    panelSettings.data?.subscription_link_example,
    watchServerAddress,
    detectedServerAddress,
    watchPath,
    watchPort,
  ]);

  const savedPort = panelSettings.data?.subscription_ui_port;
  const savedPath = panelSettings.data?.subscription_path_prefix;
  const savedAddress = panelSettings.data?.subscription_server_address;
  const savedDetected = panelSettings.data?.detected_server_address;
  useEffect(() => {
    if (savedPort === undefined) return;
    setDetectedServerAddress(savedDetected ?? "");
    form.reset({
      subscriptionServerAddress: savedAddress ?? "",
      subscriptionPort: savedPort,
      subscriptionPath: savedPath ?? "sub",
    });
  }, [form, savedPort, savedPath, savedAddress, savedDetected]);

  async function onSave(values: SubscriptionSettingsValues) {
    const baseline = form.formState.defaultValues as SubscriptionSettingsValues;
    const addressChanged = !trimmedFieldEqual(
      values.subscriptionServerAddress,
      baseline.subscriptionServerAddress,
    );
    const portChanged = portFieldChanged(values.subscriptionPort, baseline.subscriptionPort) || needsRetry;
    const pathChanged = !trimmedFieldEqual(values.subscriptionPath, baseline.subscriptionPath);

    const panelPath = (panelSettings.data?.path_prefix || "").trim().replace(/^\/+|\/+$/g, "");
    const subPath = values.subscriptionPath.trim().replace(/^\/+|\/+$/g, "");
    if (portChanged && Number(values.subscriptionPort) === panelPort) {
      form.setError("subscriptionPort", { message: t("errors.portNumberPanel", { port: panelPort }) });
      return;
    }
    if (panelPath && panelPath.toLowerCase() === subPath.toLowerCase()) {
      form.setError("subscriptionPath", { message: t("settingsGeneral.errors.pathMatchesSubscription") });
      return;
    }

    if (!addressChanged && !portChanged && !pathChanged) {
      return;
    }

    setSaving(true);
    try {
      const payload: {
        subscription_server_address?: string;
        subscription_ui_port?: number;
        subscription_path_prefix?: string;
      } = {};
      if (addressChanged) {
        payload.subscription_server_address = values.subscriptionServerAddress.trim();
      }
      if (portChanged) payload.subscription_ui_port = values.subscriptionPort;
      if (pathChanged) payload.subscription_path_prefix = values.subscriptionPath.trim();

      const latest = await settingsApi.updateSubscriptionSettings(
        payload,
        PROTOCOL_SETTINGS_TIMEOUT_MS,
      );

      syncSubscriptionSettingsCache(latest);
      setDetectedServerAddress(latest.detected_server_address ?? "");
      form.reset({
        subscriptionServerAddress: latest.subscription_server_address ?? "",
        subscriptionPort: latest.subscription_ui_port,
        subscriptionPath: latest.subscription_path_prefix,
      });

      void queryClient.invalidateQueries({ queryKey: ["settings", "panel"] });
      void queryClient.invalidateQueries({
        predicate: (q) => isSubscriptionLinkQueryKey(q.queryKey),
        refetchType: "all",
      });
      const operation = latest.subscription_port_apply;
      if (!portChanged) {
        toast.success(t("settingsSubscription.toasts.saved"));
      } else if (operation?.phase === "applied") {
        watchedApply.current = null;
        toast.success(t("settingsSubscription.toasts.savedPortListening"));
      } else if (operation?.phase === "failed" || operation?.phase === "unknown") {
        watchedApply.current = null;
        toast.error(t("settingsSubscription.portApplyFailed"));
      } else {
        watchedApply.current = operation?.id ?? null;
        toast.success(t("settingsSubscription.toasts.savedPortApplying"));
      }
    } catch (err) {
      void queryClient.invalidateQueries({ queryKey: ["settings", "panel"] });
      toast.error(err instanceof ApiError ? err.message : t("settingsSubscription.toasts.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={form.handleSubmit(onSave)} className="space-y-4">
      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("settingsSubscription.title")}</CardTitle>
          <CardDescription>{t("settingsSubscription.description")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="subscription-server-address">{t("settingsSubscription.hostLabel")}</Label>
            <Input
              id="subscription-server-address"
              placeholder="sub.example.com"
              autoComplete="off"
              spellCheck={false}
              disabled={formLocked}
              {...form.register("subscriptionServerAddress")}
            />
            {form.formState.errors.subscriptionServerAddress ? (
              <p className="text-xs text-destructive">
                {form.formState.errors.subscriptionServerAddress.message}
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">
                {detectedServerAddress
                  ? t("settingsSubscription.hostHintDetected", { ip: detectedServerAddress })
                  : t("settingsSubscription.hostHint")}
              </p>
            )}
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="subscription-port">{t("settingsSubscription.portLabel")}</Label>
              <Input
                id="subscription-port"
                type="number"
                min={1}
                max={65535}
                disabled={formLocked}
                {...form.register("subscriptionPort", numberInputRegisterOptions)}
              />
              {form.formState.errors.subscriptionPort ? (
                <p className="text-xs text-destructive">
                  {form.formState.errors.subscriptionPort.message}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">
                  {t("settingsSubscription.portHint", { port: panelPort })}
                </p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="subscription-path">{t("settingsSubscription.pathLabel")}</Label>
              <Input
                id="subscription-path"
                disabled={formLocked}
                {...form.register("subscriptionPath")}
              />
              {form.formState.errors.subscriptionPath ? (
                <p className="text-xs text-destructive">
                  {form.formState.errors.subscriptionPath.message}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">{t("settingsSubscription.pathHint")}</p>
              )}
            </div>
          </div>

          <div className="min-w-0 rounded-lg surface-sunken p-3 text-sm">
            <p className="font-medium text-foreground">{t("settingsSubscription.linkFormatTitle")}</p>
            <p dir="ltr" className="mt-1 break-all font-mono text-xs text-muted-foreground">{previewUrl}</p>
          </div>

          {applyPending && <p role="status" className="text-sm text-muted-foreground">{t("settingsSubscription.toasts.savedPortApplying")}</p>}
          {apply?.phase === "applied" && <p role="status" className="text-sm text-muted-foreground">{t("settingsSubscription.portApplySucceeded")}</p>}
          {needsRetry && <p role="alert" className="text-sm text-destructive">{portFailure}</p>}
          <div className="flex min-w-0 flex-wrap items-center justify-end gap-3">
            <p className="min-w-0 flex-1 text-sm text-muted-foreground">
              {hasUnsavedChanges
                ? t("settingsSubscription.unsavedChanges")
                : t("settingsSubscription.portalUrlHint")}
            </p>
            <Button type="submit" className="shrink-0" disabled={formLocked || (!hasUnsavedChanges && !needsRetry)}>
              {!canWrite
                ? t("settingsSubscription.readOnly")
                : saving
                  ? t("settingsSubscription.saving")
                  : t("settingsSubscription.save")}
            </Button>
          </div>
        </CardContent>
      </Card>
    </form>
  );
}
