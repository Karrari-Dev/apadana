import { describe, expect, it } from "vitest";
import { z } from "zod";
import { loginFormSchema, setupFormSchema } from "./form-validation";
import { t } from "@/lib/i18n";

const errors = (schema: z.ZodType, input: unknown) => {
  const result = schema.safeParse(input);
  return result.success ? {} : result.error.flatten().fieldErrors;
};

describe.each(["en", "fa"] as const)("authentication form validation in %s", (locale) => {
  const translate = (key: string) => t(locale, key);
  it("reports both blank login inputs and leaves the code optional until requested", () => {
    const schema = loginFormSchema(translate, false);
    expect(errors(schema, { username: " ", password: "", totpCode: "" })).toEqual({
      username: [translate("auth.usernameRequired")],
      password: [translate("auth.passwordRequired")],
    });
    expect(schema.safeParse({ username: "admin", password: "pass" }).success).toBe(true);
    expect(translate("auth.usernameRequired")).not.toBe("auth.usernameRequired");
  });
  it("requires a code only during the MFA challenge and accepts backup codes", () => {
    const schema = loginFormSchema(translate, true);
    expect(errors(schema, { username: "admin", password: "pass", totpCode: " " })).toEqual({
      totpCode: [translate("auth.totpRequired")],
    });
    expect(schema.safeParse({ username: "admin", password: "pass", totpCode: "ABCD-1234" }).success).toBe(true);
  });
  it("distinguishes missing password confirmation from a mismatch", () => {
    const schema = setupFormSchema(translate);
    expect(errors(schema, { username: "", password: "", confirmPassword: "" })).toEqual({
      username: [translate("auth.usernameRequired")],
      password: [translate("auth.passwordRequired")],
      confirmPassword: [translate("auth.confirmPasswordRequired")],
    });
    expect(errors(schema, { username: "admin", password: "pass1", confirmPassword: "" })).toEqual({
      confirmPassword: [translate("auth.confirmPasswordRequired")],
    });
    expect(errors(schema, { username: "admin", password: "pass1", confirmPassword: "different1" })).toEqual({
      confirmPassword: [translate("auth.passwordMismatch")],
    });
    expect(schema.safeParse({ username: "admin", password: "pass1", confirmPassword: "pass1" }).success).toBe(true);
  });
});
