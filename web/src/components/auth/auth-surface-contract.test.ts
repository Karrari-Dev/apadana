import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("shared authentication surface", () => {
  const login = read("../../app/login/page.tsx");
  const setup = read("../../app/setup/page.tsx");
  const style = read("../../app/login/login.module.css");

  it("uses the same card, form, username and password controls, and submit style on both routes", () => {
    for (const page of [login, setup]) {
      expect(page).toContain("<AuthCard");
      expect(page).toContain('className={styles.form}');
      expect(page).toContain('className={styles.fieldGroup}');
      expect(page).toMatch(/<Input\s+id="username"/);
      expect(page).toMatch(/<PasswordInput\s+id="password"/);
      expect(page).toMatch(/<Button type="submit" className=\{styles.submit\}/);
      expect(page).toContain("<AuthFooter />");
    }
    expect(style).toMatch(/\.authCard\s*\{[^}]*inline-size:\s*min\(448px, 100%\)/);
    expect(style).toMatch(/\.toolbar \[data-theme-toggle\]\s*\{[^}]*border-radius:\s*12px/);
    const toggle = read("../layout/theme-toggle.tsx");
    expect(toggle).toContain('data-theme-toggle=""');
    expect(toggle).toContain('rounded-[12px]');
  });

  it("describes every invalid authentication input with its own adjacent feedback", () => {
    for (const [page, fields] of [[login, ["login-username-error", "login-password-error", "login-mfa-error"]], [setup, ["setup-username-error", "setup-password-error", "setup-confirm-password-error"]]] as const) {
      for (const field of fields) {
        expect(page).toMatch(new RegExp(String.raw`aria-describedby=\{[^\n]*${field}[^\n]*\}\n\s+\{\.\.\.form\.register.+?\}\n\s+/>[\s\S]{0,180}<AuthFieldFeedback id="${field}"`));
      }
    }
    const feedback = read("./auth-field-feedback.tsx");
    expect(feedback).toContain('id={id} role="alert"');
  });

  it("uses a shared default card height without clipping additional form content", () => {
    const card = read("./auth-card.tsx");
    expect(card).toContain("styles.authFormCard");
    expect(style).toMatch(/\.authFormCard\s*\{[^}]*min-block-size:\s*[^;]+;/);
    expect(style).not.toMatch(/\.authFormCard\s*\{[^}]*[;{]\s*(height|block-size|max-block-size|overflow):/);
  });
});

describe("panel checkbox marker", () => {
  it("shares the same check and dash glyph between controls and menu selections", () => {
    const checkbox = read("../ui/checkbox.tsx");
    const dropdown = read("../ui/dropdown-menu.tsx");
    const checkboxStyle = read("../ui/checkbox.module.css");
    expect(checkbox).toContain("<CheckboxMark />");
    expect(dropdown).toContain("<CheckboxMark />");
    expect(checkboxStyle).toContain("background: var(--apd-neo-checkbox-fill)");
    expect(checkboxStyle).toContain("color: var(--apd-neo-checkbox-ink)");
  });
});
