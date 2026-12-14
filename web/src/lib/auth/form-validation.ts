import { z } from "zod";

type Translate = (key: string) => string;

function username(t: Translate) {
  return z.string().refine((value) => value.trim() !== "", t("auth.usernameRequired")).pipe(
    z.string().min(3, t("auth.usernameMin")).max(64, t("auth.usernameMax"))
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]*$/, t("auth.usernamePattern")),
  );
}

export function loginFormSchema(t: Translate, needsMfa: boolean) {
  return z.object({
    username: username(t),
    password: z.string().min(1, t("auth.passwordRequired")),
    totpCode: z.string().optional()
      .refine((value) => !needsMfa || Boolean(value?.trim()), t("auth.totpRequired")),
  });
}

export function setupFormSchema(t: Translate) {
  return z.object({
    username: username(t),
    password: z.string().refine((value) => value.trim() !== "", t("auth.passwordRequired")).pipe(
      z.string().min(4, t("auth.passwordMin")).max(128, t("auth.passwordMax"))
        .refine((value) => /[A-Za-z]/.test(value) && /\d/.test(value), t("auth.passwordComplexity")),
    ),
    confirmPassword: z.string()
      .refine((value) => value.trim() !== "", t("auth.confirmPasswordRequired")),
  }).refine((value) => !value.confirmPassword.trim() || value.password === value.confirmPassword, {
    message: t("auth.passwordMismatch"),
    path: ["confirmPassword"],
  });
}
