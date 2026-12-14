"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { settingsApi } from "@/lib/api/endpoints";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { DropdownSelect } from "@/components/ui/dropdown-select";
import { Switch } from "@/components/ui/switch";
import { formatDate } from "@/lib/utils";
import type { TelegramSettings } from "@/types/api";

const BACKUP_INTERVALS = [
  { value: 30, key: "m30" },
  { value: 60, key: "h1" },
  { value: 120, key: "h2" },
  { value: 360, key: "h6" },
  { value: 720, key: "h12" },
  { value: 1440, key: "h24" },
] as const;

type AlertToggle = "notify_node_offline" | "notify_user_expired" | "notify_login" | "notify_system";

const ALERT_TOGGLES: { id: string; field: AlertToggle; label: string }[] = [
  { id: "notifyOffline", field: "notify_node_offline", label: "settingsTelegram.notifyNodeOffline" },
  { id: "notifyExpired", field: "notify_user_expired", label: "settingsTelegram.notifyUserExpired" },
  { id: "notifyLogin", field: "notify_login", label: "settingsTelegram.notifyLogin" },
  { id: "notifySystem", field: "notify_system", label: "settingsTelegram.notifySystem" },
];

export function SettingsTelegramPanel() {
  const { t } = useI18n();
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);
  const [form, setForm] = useState<TelegramSettings>({
    enabled: false,
    chat_id: "",
    notify_node_offline: true,
    notify_user_expired: true,
    notify_login: true,
    notify_system: true,
    backup_enabled: false,
    backup_interval_minutes: 60,
    backup_next_run_hint: "",
    configured: false,
    token_hint: "",
  });
  const [botToken, setBotToken] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setLoadFailed(false);
    try {
      setForm(await settingsApi.telegram());
    } catch {
      setLoadFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    if (loading || loadFailed) return;
    setBusy(true);
    try {
      const updated = await settingsApi.updateTelegram({
        enabled: form.enabled,
        chat_id: form.chat_id,
        notify_node_offline: form.notify_node_offline,
        notify_user_expired: form.notify_user_expired,
        notify_login: form.notify_login,
        notify_system: form.notify_system,
        backup_enabled: form.backup_enabled,
        backup_interval_minutes: form.backup_interval_minutes,
        bot_token: botToken || undefined,
      });
      setForm(updated);
      setBotToken("");
      toast.success(t("settingsTelegram.toasts.saved"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsTelegram.toasts.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function sendTest() {
    setBusy(true);
    try {
      await settingsApi.testTelegram();
      toast.success(t("settingsTelegram.toasts.testSent"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsTelegram.toasts.testFailed"));
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <Card className="enterprise-card">
        <CardContent className="py-8 text-sm text-muted-foreground">{t("common.loading")}</CardContent>
      </Card>
    );
  }

  if (loadFailed) {
    return (
      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("settingsTelegram.title")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p role="alert" className="text-sm text-muted-foreground">{t("settingsTelegram.loadFailed")}</p>
          <Button type="button" onClick={() => void load()}>{t("common.retry")}</Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="enterprise-card">
      <CardHeader>
        <CardTitle>{t("settingsTelegram.title")}</CardTitle>
      </CardHeader>
      <CardContent className="max-w-lg space-y-5">
        <p className="text-sm text-muted-foreground">{t("settingsTelegram.description")}</p>

        <div className="space-y-3">
          <div className="space-y-2">
            <Label htmlFor="chatId">{t("settingsTelegram.chatId")}</Label>
            <Input
              id="chatId"
              value={form.chat_id}
              onChange={(e) => setForm((f) => ({ ...f, chat_id: e.target.value }))}
            />
            <p className="text-xs text-muted-foreground">{t("settingsTelegram.chatIdHint")}</p>
          </div>
          <div className="space-y-2">
            <Label htmlFor="botToken">
              {form.configured
                ? t("settingsTelegram.botTokenSaved", { hint: form.token_hint })
                : t("settingsTelegram.botToken")}
            </Label>
            <PasswordInput
              id="botToken"
              type="password"
              placeholder={form.configured ? t("settingsTelegram.botTokenKeep") : "123456:ABC…"}
              value={botToken}
              onChange={(e) => setBotToken(e.target.value)}
            />
          </div>
        </div>

        <div className="space-y-3 border-t border-border/60 pt-4">
          <div className="flex items-center justify-between gap-3">
            <Label htmlFor="telegramEnabled" className="font-semibold">
              {t("settingsTelegram.enabled")}
            </Label>
            <Switch
              id="telegramEnabled"
              checked={form.enabled}
              onCheckedChange={(checked) => setForm((f) => ({ ...f, enabled: checked }))}
            />
          </div>
          <p className="text-xs text-muted-foreground">{t("settingsTelegram.alertsHint")}</p>
          {ALERT_TOGGLES.map((toggle) => (
            <div key={toggle.field} className="flex items-center justify-between gap-3">
              <Label htmlFor={toggle.id} className="font-normal text-muted-foreground">
                {t(toggle.label)}
              </Label>
              <Switch
                id={toggle.id}
                disabled={!form.enabled}
                checked={form[toggle.field]}
                onCheckedChange={(checked) => setForm((f) => ({ ...f, [toggle.field]: checked }))}
              />
            </div>
          ))}
        </div>

        <div className="space-y-3 border-t border-border/60 pt-4">
          <div className="flex items-center justify-between gap-3">
            <Label htmlFor="backupEnabled" className="font-semibold">
              {t("settingsTelegram.backupEnabled")}
            </Label>
            <Switch
              id="backupEnabled"
              checked={form.backup_enabled}
              onCheckedChange={(checked) => setForm((f) => ({ ...f, backup_enabled: checked }))}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="backupInterval">{t("settingsTelegram.interval")}</Label>
            <DropdownSelect
              id="backupInterval"
              aria-label={t("settingsTelegram.interval")}
              value={String(form.backup_interval_minutes)}
              onValueChange={(value) =>
                setForm((f) => ({ ...f, backup_interval_minutes: Number(value) }))
              }
              options={BACKUP_INTERVALS.map((item) => ({
                value: String(item.value),
                label: t(`settingsTelegram.intervals.${item.key}`),
              }))}
            />
            {form.backup_enabled && form.backup_next_run_hint ? (
              <p className="text-xs text-muted-foreground">
                {t("settingsTelegram.nextRun", { time: formatDate(form.backup_next_run_hint) })}
              </p>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button type="button" disabled={busy} onClick={() => void save()}>
            {t("settingsTelegram.save")}
          </Button>
          <Button
            type="button"
            variant="secondary"
            disabled={busy || !form.configured || !form.chat_id}
            onClick={() => void sendTest()}
          >
            {t("settingsTelegram.test")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
