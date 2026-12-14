"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { authApi } from "@/lib/api/endpoints";
import { copyTextToClipboard } from "@/lib/copy-text";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";

export function SettingsMfaPanel() {
  const { t } = useI18n();
  const [enabled, setEnabled] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [setupSecret, setSetupSecret] = useState<string | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [currentPassword, setCurrentPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setLoadError(false);
    try {
      const status = await authApi.mfaStatus();
      setEnabled(status.enabled);
    } catch {
      setLoadError(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  async function beginSetup() {
    setBusy(true);
    try {
      const result = await authApi.mfaSetup();
      setSetupSecret(result.secret);
      setQrDataUrl(result.qr_data_url);
      toast.message(t("settingsMfa.setupScan"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsMfa.setupFailed"));
    } finally {
      setBusy(false);
    }
  }

  function validateCredentials(): boolean {
    setSubmitted(true);
    return Boolean(currentPassword && code.trim());
  }

  async function confirmEnable() {
    if (!validateCredentials()) return;
    setBusy(true);
    try {
      const result = await authApi.mfaEnable({ current_password: currentPassword, code: code.trim() });
      setEnabled(true);
      setSetupSecret(null);
      setQrDataUrl(null);
      setSubmitted(false);
      setCurrentPassword("");
      setCode("");
      setBackupCodes(result.backup_codes);
      toast.success(t("settingsMfa.enabledToast"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsMfa.enableFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function disableMfa() {
    if (!validateCredentials()) return;
    setBusy(true);
    try {
      await authApi.mfaDisable({ current_password: currentPassword, code: code.trim() });
      setEnabled(false);
      setSubmitted(false);
      setCurrentPassword("");
      setCode("");
      setBackupCodes(null);
      toast.success(t("settingsMfa.disabledToast"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsMfa.disableFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function copyBackupCodes() {
    if (!backupCodes?.length) {
      return;
    }
    try {
      await copyTextToClipboard(backupCodes.join("\n"));
      toast.success(t("common.copied"));
    } catch {
      toast.error(t("common.copy"));
    }
  }

  if (loading) {
    return (
      <Card className="enterprise-card">
        <CardContent className="py-8 text-sm text-muted-foreground">{t("common.loading")}</CardContent>
      </Card>
    );
  }

  if (loadError) {
    return (
      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("settingsMfa.title")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p role="alert" className="text-sm text-destructive">{t("common.error")}</p>
          <Button type="button" variant="outline" onClick={() => void loadStatus()}>
            {t("common.retry")}
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="enterprise-card">
      <CardHeader>
        <CardTitle>{t("settingsMfa.title")}</CardTitle>
        <CardDescription>
          {enabled ? t("settingsMfa.descriptionEnabled") : t("settingsMfa.descriptionDisabled")}
        </CardDescription>
      </CardHeader>
      <CardContent className="max-w-md space-y-4">
        {backupCodes ? (
          <>
            <p className="text-sm font-medium">{t("settingsMfa.backupCodesTitle")}</p>
            <p className="text-sm text-muted-foreground">{t("settingsMfa.backupCodesHint")}</p>
            <ul className="grid grid-cols-2 gap-2 font-mono text-sm">
              {backupCodes.map((item) => (
                <li key={item} className="rounded border px-2 py-1">
                  {item}
                </li>
              ))}
            </ul>
            <div className="flex gap-2">
              <Button type="button" variant="outline" onClick={() => void copyBackupCodes()}>
                {t("settingsMfa.copyBackupCodes")}
              </Button>
              <Button type="button" onClick={() => setBackupCodes(null)}>
                {t("settingsMfa.backupCodesSaved")}
              </Button>
            </div>
          </>
        ) : enabled ? (
          <>
            <p className="text-sm text-muted-foreground">{t("settingsMfa.statusEnabled")}</p>
            <div className="space-y-2">
              <Label htmlFor="mfaDisablePassword">{t("settingsMfa.currentPassword")}</Label>
              <PasswordInput
                id="mfaDisablePassword"
                aria-invalid={submitted && !currentPassword}
                aria-describedby={submitted && !currentPassword ? "mfaDisablePassword-error" : undefined}
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
              />
              {submitted && !currentPassword ? <p id="mfaDisablePassword-error" role="alert" className="text-xs text-destructive">{t("settingsMfa.passwordRequired")}</p> : null}
            </div>
            <div className="space-y-2">
              <Label htmlFor="mfaDisableCode">{t("settingsMfa.authenticatorOrBackup")}</Label>
              <Input
                id="mfaDisableCode"
                aria-invalid={submitted && !code.trim()}
                aria-describedby={submitted && !code.trim() ? "mfaDisableCode-error" : undefined}
                inputMode="text"
                autoComplete="one-time-code"
                maxLength={16}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
              {submitted && !code.trim() ? <p id="mfaDisableCode-error" role="alert" className="text-xs text-destructive">{t("settingsMfa.disableCodeRequired")}</p> : null}
            </div>
            <Button type="button" variant="destructive" disabled={busy} onClick={() => void disableMfa()}>
              {t("settingsMfa.disableButton")}
            </Button>
          </>
        ) : setupSecret ? (
          <>
            {qrDataUrl ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img src={qrDataUrl} alt="" className="mx-auto h-48 w-48 rounded border" />
            ) : null}
            <p className="break-all text-xs text-muted-foreground">
              {t("settingsMfa.manualKey", { secret: setupSecret })}
            </p>
            <div className="space-y-2">
              <Label htmlFor="mfaEnablePassword">{t("settingsMfa.currentPassword")}</Label>
              <PasswordInput
                id="mfaEnablePassword"
                aria-invalid={submitted && !currentPassword}
                aria-describedby={submitted && !currentPassword ? "mfaEnablePassword-error" : undefined}
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
              />
              {submitted && !currentPassword ? <p id="mfaEnablePassword-error" role="alert" className="text-xs text-destructive">{t("settingsMfa.passwordRequired")}</p> : null}
            </div>
            <div className="space-y-2">
              <Label htmlFor="mfaEnableCode">{t("settingsMfa.authenticatorCode")}</Label>
              <Input
                id="mfaEnableCode"
                aria-invalid={submitted && !code.trim()}
                aria-describedby={submitted && !code.trim() ? "mfaEnableCode-error" : undefined}
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={16}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
              {submitted && !code.trim() ? <p id="mfaEnableCode-error" role="alert" className="text-xs text-destructive">{t("settingsMfa.codeRequired")}</p> : null}
            </div>
            <Button type="button" disabled={busy} onClick={() => void confirmEnable()}>
              {t("settingsMfa.confirmEnable")}
            </Button>
          </>
        ) : (
          <Button type="button" disabled={busy} onClick={() => void beginSetup()}>
            {t("settingsMfa.setupButton")}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
