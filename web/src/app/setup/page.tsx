"use client";

import { useEffect, useMemo, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { setupFormSchema } from "@/lib/auth/form-validation";
import { AuthFieldFeedback } from "@/components/auth/auth-field-feedback";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { ErrorBoundary } from "@/components/error-boundary";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPrefix, usePanelRouter } from "@/components/providers/panel-prefix-provider";
import { ApiError } from "@/lib/api/client";
import { authApi } from "@/lib/api/endpoints";
import { panelAuth } from "@/lib/auth/session";
import { PasswordStrengthField } from "@/components/auth/password-strength-field";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { AuthFooter } from "@/components/auth/auth-footer";
import { AuthCard } from "@/components/auth/auth-card";
import styles from "../login/login.module.css";

interface FormValues {
  username: string;
  password: string;
  confirmPassword: string;
}

export default function SetupPage() {
  const { t } = useI18n();
  return (
    <ErrorBoundary fallbackTitle={t("auth.setupUnavailableTitle")} publicSafe>
      <SetupPageInner />
    </ErrorBoundary>
  );
}

function SetupPageInner() {
  const { ready } = usePanelPrefix();
  const router = usePanelRouter();
  const { t } = useI18n();
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [token, setToken] = useState("");
  const schema = useMemo(() => setupFormSchema(t), [t]);

  const form = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: { username: "", password: "", confirmPassword: "" },
  });

  useEffect(() => {
    setToken(new URLSearchParams(window.location.search).get("token") ?? "");
  }, []);

  useEffect(() => {
    if (!ready) return;
    let cancelled = false;
    (async () => {
      try {
        const status = await authApi.status();
        if (cancelled) return;
        if (!status.setup_required) {
          router.replace(panelAuth.isAuthenticated() ? "/users" : "/login");
          return;
        }
      } catch {
        setError(t("auth.apiUnreachable"));
      } finally {
        if (!cancelled) setChecking(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [ready, router, t]);

  async function onSubmit(values: FormValues) {
    setLoading(true);
    setError(null);
    try {
      const result = await authApi.setup({
        username: values.username,
        password: values.password,
        token,
      });
      panelAuth.login(result.admin, result.csrf_token);
      router.replace("/users");
    } catch (err) {
      setError(err instanceof ApiError && (err.status === 401 || err.status === 404) ? t("auth.setupNeedLink") : err instanceof ApiError ? err.message : t("auth.setupFailed"));
    } finally {
      setLoading(false);
    }
  }

  if (!checking && token.length !== 64) {
    return (
      <div className={`${styles.page} app-fill-h-pad`} data-auth-setup>
        <main className={styles.stage}>
          <AuthCard
            titleId="setup-unavailable-title"
            title={t("auth.setupUnavailableTitle")}
            description={t("auth.setupNeedLink")}
            showLogo={false}
          />
        </main>
      </div>
    );
  }

  if (checking) {
    return (
      <div className={`${styles.page} app-fill-h-pad`}>
        <div className={styles.stage} role="status">
          <span suppressHydrationWarning>{t("common.loading")}</span>
        </div>
      </div>
    );
  }

  return (
    <div className={`${styles.page} app-fill-h-pad`} data-auth-setup>
      <div className={styles.toolbar}>
        <ThemeToggle />
      </div>

      <main className={styles.stage}>
        <AuthCard titleId="setup-title" title={t("auth.setupTitle")} description={t("auth.setupDescription")}>
          <form onSubmit={form.handleSubmit(onSubmit)} className={styles.form} autoComplete="off" aria-busy={loading}>
            <div className={styles.fieldGroup}>
              <Label htmlFor="username">{t("auth.username")}</Label>
              <Input
                id="username"
                dir="ltr"
                autoComplete="username"
                aria-required="true"
                aria-invalid={!!form.formState.errors.username}
                aria-describedby={form.formState.errors.username ? "setup-username-error" : undefined}
                {...form.register("username")}
              />
              <AuthFieldFeedback id="setup-username-error" message={form.formState.errors.username?.message} />
            </div>
            <div className={styles.fieldGroup}>
              <Label htmlFor="password">{t("auth.password")}</Label>
              <PasswordInput
                id="password"
                type="password"
                autoComplete="new-password"
                aria-required="true"
                aria-invalid={!!form.formState.errors.password}
                aria-describedby={form.formState.errors.password ? "setup-password-error" : undefined}
                {...form.register("password")}
              />
              <PasswordStrengthField password={form.watch("password")} />
              <AuthFieldFeedback id="setup-password-error" message={form.formState.errors.password?.message} />
            </div>
            <div className={styles.fieldGroup}>
              <Label htmlFor="confirmPassword">{t("auth.confirmPassword")}</Label>
              <PasswordInput
                id="confirmPassword"
                type="password"
                autoComplete="new-password"
                aria-required="true"
                aria-invalid={!!form.formState.errors.confirmPassword}
                aria-describedby={form.formState.errors.confirmPassword ? "setup-confirm-password-error" : undefined}
                {...form.register("confirmPassword")}
              />
              <AuthFieldFeedback id="setup-confirm-password-error" message={form.formState.errors.confirmPassword?.message} />
            </div>
            {error && <p className="text-sm text-destructive" role="alert">{error}</p>}
            <Button type="submit" className={styles.submit} disabled={loading}>
              {loading ? t("auth.creating") : t("auth.createAdmin")}
            </Button>
          </form>
        </AuthCard>
      </main>
      <AuthFooter />
    </div>
  );
}
