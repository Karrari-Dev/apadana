import { describe, expect, it } from "vitest";
import { accountFormSchema } from "./settings-account-panel";

const schema = accountFormSchema((key) => key);
const valid = { currentPassword: "synthetic input", username: "SyntheticAdmin", newPassword: "", confirmPassword: "" };

describe("credential form validation", () => {
  it("allows a username change without replacing the password", () => {
    expect(schema.safeParse(valid).success).toBe(true);
  });

  it("reports each mandatory empty field separately", () => {
    const result = schema.safeParse({ ...valid, currentPassword: "", username: " " });
    expect(result.error?.flatten().fieldErrors).toMatchObject({
      currentPassword: ["settingsAccount.validation.currentPassword"],
      username: expect.arrayContaining(["settingsAccount.validation.username"]),
    });
  });

  it("only requires confirmation when entering a new password", () => {
    const result = schema.safeParse({ ...valid, newPassword: "synthetic8" });
    expect(result.error?.flatten().fieldErrors.confirmPassword).toEqual(["settingsAccount.validation.confirmPassword"]);
  });
});
