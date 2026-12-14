"use client";

import { useEffect, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { authApi } from "@/lib/api/endpoints";
import { panelAuth } from "@/lib/auth/session";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { PasswordStrengthField } from "@/components/auth/password-strength-field";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";

export function accountFormSchema(t: (key: string) => string) {
  return z.object({
    currentPassword: z.string().min(1, t("settingsAccount.validation.currentPassword")),
    username: z.string().trim()
      .min(1, t("settingsAccount.validation.username"))
      .min(3, t("settingsAccount.validation.usernameFormat"))
      .max(64, t("settingsAccount.validation.usernameFormat"))
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]*$/, t("settingsAccount.validation.usernameFormat")),
    newPassword: z.string().refine((value) => !value || (value.length >= 4 && /[A-Za-z]/.test(value) && /\d/.test(value)), t("settingsAccount.validation.newPassword")),
    confirmPassword: z.string(),
  }).superRefine(({ newPassword, confirmPassword }, ctx) => {
    if (newPassword !== confirmPassword) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [newPassword ? "confirmPassword" : "newPassword"],
        message: t(!newPassword ? "settingsAccount.validation.enterNewPassword" : !confirmPassword ? "settingsAccount.validation.confirmPassword" : "settingsAccount.validation.passwordMismatch"),
      });
    }
  });
}

type FormValues = z.infer<ReturnType<typeof accountFormSchema>>;

export function SettingsAccountPanel() {
  const [loading, setLoading] = useState(false);
  const session = useAdminSession();
  const { t } = useI18n();

  const form = useForm<FormValues>({
    resolver: zodResolver(accountFormSchema(t)),
    defaultValues: {
      currentPassword: "",
      username: session?.username ?? "",
      newPassword: "",
      confirmPassword: "",
    },
  });

  useEffect(() => {
    if (session?.username) {
      form.setValue("username", session.username);
    }
  }, [session?.username, form]);

  async function onSubmit(values: FormValues) {
    setLoading(true);
    try {
      const result = await authApi.updateMe({
        current_password: values.currentPassword,
        username: values.username.trim(),
        new_password: values.newPassword,
      });
      panelAuth.login(result.admin, result.csrf_token);
      toast.success(t("settingsAccount.toasts.updated"));
      form.reset({
        currentPassword: "",
        username: result.admin.username,
        newPassword: "",
        confirmPassword: "",
      });
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settingsAccount.toasts.updateFailed"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card className="enterprise-card">
      <CardHeader>
        <CardTitle>{t("settingsAccount.title")}</CardTitle>
        <CardDescription>{t("settingsAccount.description")}</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={form.handleSubmit(onSubmit)} className="max-w-md space-y-4" autoComplete="off">
          <div className="space-y-2">
            <Label htmlFor="currentPassword">{t("settingsAccount.currentPassword")}</Label>
            <PasswordInput
              id="currentPassword"
              aria-invalid={!!form.formState.errors.currentPassword}
              aria-describedby={form.formState.errors.currentPassword ? "currentPassword-error" : undefined}
              type="password"
              autoComplete="current-password"
              {...form.register("currentPassword")}
            />
            {form.formState.errors.currentPassword && (
              <p id="currentPassword-error" role="alert" className="text-xs text-destructive">
                {form.formState.errors.currentPassword.message}
              </p>
            )}
          </div>

          <div className="space-y-2">
            <Label htmlFor="username">{t("settingsAccount.newUsername")}</Label>
            <Input
              id="username"
              aria-invalid={!!form.formState.errors.username}
              aria-describedby={form.formState.errors.username ? "username-error" : undefined}
              autoComplete="off"
              autoCorrect="off"
              spellCheck={false}
              {...form.register("username")}
            />
            {form.formState.errors.username && (
              <p id="username-error" role="alert" className="text-xs text-destructive">{form.formState.errors.username.message}</p>
            )}
          </div>

          <div className="space-y-2">
            <Label htmlFor="newPassword">{t("settingsAccount.newPassword")}</Label>
            <PasswordInput
              id="newPassword"
              aria-invalid={!!form.formState.errors.newPassword}
              aria-describedby={form.formState.errors.newPassword ? "newPassword-error" : undefined}
              type="password"
              autoComplete="new-password"
              {...form.register("newPassword")}
            />
            <PasswordStrengthField password={form.watch("newPassword")} />
            <p className="text-xs text-muted-foreground">{t("settingsAccount.keepPasswordHint")}</p>
            {form.formState.errors.newPassword && (
              <p id="newPassword-error" role="alert" className="text-xs text-destructive">{form.formState.errors.newPassword.message}</p>
            )}
          </div>

          <div className="space-y-2">
            <Label htmlFor="confirmPassword">{t("settingsAccount.confirmPassword")}</Label>
            <PasswordInput
              id="confirmPassword"
              aria-invalid={!!form.formState.errors.confirmPassword}
              aria-describedby={form.formState.errors.confirmPassword ? "confirmPassword-error" : undefined}
              type="password"
              autoComplete="new-password"
              {...form.register("confirmPassword")}
            />
            {form.formState.errors.confirmPassword && (
              <p id="confirmPassword-error" role="alert" className="text-xs text-destructive">
                {form.formState.errors.confirmPassword.message}
              </p>
            )}
          </div>

          <Button type="submit" disabled={loading}>
            {loading ? t("settingsAccount.saving") : t("settingsAccount.save")}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
