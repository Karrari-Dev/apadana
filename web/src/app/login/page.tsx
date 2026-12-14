"use client";

import { useEffect, useLayoutEffect, useMemo, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { loginFormSchema } from "@/lib/auth/form-validation";
import { AuthFieldFeedback } from "@/components/auth/auth-field-feedback";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { AuthCard } from "@/components/auth/auth-card";
import { ErrorBoundary } from "@/components/error-boundary";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPrefix } from "@/components/providers/panel-prefix-provider";
import { ApiError } from "@/lib/api/client";
import { authApi } from "@/lib/api/endpoints";
import { resetPanelQueryCache } from "@/lib/auth/query-cache";
import { panelAuth } from "@/lib/auth/session";
import { panelPath, readImmediatePanelPrefix } from "@/lib/panel-path";
import { clearPendingRebindLogin } from "@/lib/panel-rebind";
import { setSuppressLoginRedirect } from "@/lib/suppress-login-redirect";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { AuthFooter } from "@/components/auth/auth-footer";
import styles from "./login.module.css";

interface FormValues {
  username: string;
  password: string;
  totpCode?: string;
}

function absoluteUrl(path: string): string {
  if (typeof window === "undefined") return path;
  return `${window.location.protocol}//${window.location.hostname}${
    window.location.port ? `:${window.location.port}` : ""
  }${path}`;
}

function prefixedRoute(route: string, prefix: string): string {
  const raw = route.startsWith("/") ? route : `/${route}`;
  let path = panelPath(raw, prefix);
  if (path !== "/" && !path.endsWith("/")) {
    path = `${path}/`;
  }
  return path;
}

export default function LoginPage() {
  const { t } = useI18n();
  return (
    <ErrorBoundary fallbackTitle={t("auth.loginUnavailableTitle")} publicSafe>
      <LoginPageInner />
    </ErrorBoundary>
  );
}

function LoginPageInner() {
  const { t } = useI18n();
  const { prefix } = usePanelPrefix();
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [loading, setLoading] = useState(false);
  const [sessionProbe, setSessionProbe] = useState(true);
  const [needsMfa, setNeedsMfa] = useState(false);

  const effectivePrefix = prefix || readImmediatePanelPrefix();

  const schema = useMemo(() => loginFormSchema(t, needsMfa), [t, needsMfa]);

  const form = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: { username: "", password: "", totpCode: "" },
  });

  useLayoutEffect(() => {
    setSuppressLoginRedirect(false);
    clearPendingRebindLogin();
  }, []);

  useLayoutEffect(() => {
    let cancelled = false;
    const watchdog = window.setTimeout(() => {
      if (!cancelled) setSessionProbe(false);
    }, 3_000);

    (async () => {
      try {
        const status = await authApi.status();
        if (cancelled) return;
        if (status.setup_required) {
          window.location.replace(absoluteUrl(prefixedRoute("/setup", effectivePrefix)));
          return;
        }
        if (panelAuth.isAuthenticated()) {
          try {
            await authApi.me();
            if (!cancelled) {
              window.location.replace(absoluteUrl(prefixedRoute("/users", effectivePrefix)));
            }
            return;
          } catch {
            panelAuth.logout();
          }
        }
      } catch {
      } finally {
        if (!cancelled) setSessionProbe(false);
      }
    })();

    return () => {
      cancelled = true;
      window.clearTimeout(watchdog);
    };
  }, [effectivePrefix]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    if (params.get("session") === "expired") setSessionExpired(true);
  }, []);

  async function onSubmit(values: { username: string; password: string; totpCode?: string }) {
    setLoading(true);
    setError(null);
    try {
      const totp = values.totpCode?.trim();
      const result = await authApi.login({
        username: values.username,
        password: values.password,
        ...(needsMfa && totp ? { totp_code: totp } : {}),
      });
      panelAuth.login(result.admin, result.csrf_token);
      resetPanelQueryCache(queryClient);
      window.location.assign(absoluteUrl(prefixedRoute("/users", effectivePrefix)));
    } catch (err) {
      if (err instanceof ApiError && err.code.toLowerCase().includes("reseller account expired")) {
        setError(t("auth.resellerExpired"));
      } else if (err instanceof ApiError && err.code.toLowerCase().includes("two-factor code required")) {
        setNeedsMfa(true);
      } else if (
        err instanceof ApiError &&
        err.code.toLowerCase().includes("invalid username or password")
      ) {
        setError(t("auth.invalidCredentials"));
      } else if (
        err instanceof ApiError &&
        err.code.toLowerCase().includes("invalid two-factor code")
      ) {
        form.setError("totpCode", { type: "server", message: t("auth.invalidTotp") }, { shouldFocus: true });
      } else {
        setError(err instanceof ApiError ? err.message : t("auth.signInFailed"));
      }
    } finally {
      setLoading(false);
    }
  }

  function editCredentials() {
    setNeedsMfa(false);
    setError(null);
    form.setValue("totpCode", "");
    form.clearErrors("totpCode");
  }

  if (sessionProbe) {
    return (
      <div className={`${styles.page} app-fill-h-pad`}>
        <div className={styles.stage} role="status">
          <span suppressHydrationWarning>{t("common.loading")}</span>
        </div>
      </div>
    );
  }

  const fieldErrors = form.formState.errors;
  const notice = error ?? (sessionExpired && !needsMfa && Object.keys(fieldErrors).length === 0 ? t("auth.sessionExpired") : null);

  return (
    <div className={`${styles.page} app-fill-h-pad`} data-login-redesign>
      {notice ? <p id="login-alert" className={styles.alert} role="alert">{notice}</p> : null}
      <div className={styles.toolbar}>
        <ThemeToggle />
      </div>

      <main className={styles.stage}>
        <AuthCard titleId="login-title" title={t("auth.signInTitle")} description={t("auth.welcome")}>
          <form
            onSubmit={form.handleSubmit(onSubmit)}
            className={styles.form}
            autoComplete="on"
            aria-describedby={notice ? "login-alert" : undefined}
            aria-busy={loading}
          >
            <div className={styles.fieldGroup}>
              <Label htmlFor="username">{t("auth.username")}</Label>
              <Input
                id="username"
                dir="ltr"
                autoComplete="username"
                disabled={needsMfa}
                aria-required="true"
                aria-invalid={!!fieldErrors.username}
                aria-describedby={fieldErrors.username ? "login-username-error" : undefined}
                {...form.register("username")}
              />
              <AuthFieldFeedback id="login-username-error" message={fieldErrors.username?.message} />
            </div>
            <div className={styles.fieldGroup}>
              <Label htmlFor="password">{t("auth.password")}</Label>
              <PasswordInput
                id="password"
                type="password"
                autoComplete="current-password"
                disabled={needsMfa}
                aria-required="true"
                aria-invalid={!!fieldErrors.password}
                aria-describedby={fieldErrors.password ? "login-password-error" : undefined}
                {...form.register("password")}
              />
              <AuthFieldFeedback id="login-password-error" message={fieldErrors.password?.message} />
            </div>
            {needsMfa && (
              <div className={styles.fieldGroup}>
                <Label htmlFor="totpCode">{t("auth.totpCode")}</Label>
                <Input
                  id="totpCode"
                  dir="ltr"
                  inputMode="text"
                  autoComplete="one-time-code"
                  maxLength={16}
                  placeholder={t("auth.totpPlaceholder")}
                  autoFocus
                  aria-required="true"
                  aria-invalid={!!fieldErrors.totpCode}
                  aria-describedby={fieldErrors.totpCode ? "login-mfa-hint login-mfa-error" : "login-mfa-hint"}
                  {...form.register("totpCode")}
                />
                <p id="login-mfa-hint" className="text-xs text-muted-foreground">{t("auth.mfaHint")}</p>
                <AuthFieldFeedback id="login-mfa-error" message={fieldErrors.totpCode?.message} />
                <button type="button" className={styles.credentialLink} onClick={editCredentials}>
                  {t("auth.useDifferentAccount")}
                </button>
              </div>
            )}
            <Button type="submit" className={styles.submit} disabled={loading}>
              {loading ? t("auth.signingIn") : needsMfa ? t("auth.verifySignIn") : t("auth.signIn")}
            </Button>
          </form>
        </AuthCard>
      </main>
      <AuthFooter />
    </div>
  );
}
