import { expect, test } from "@playwright/test";

test.describe("admin login smoke", () => {
  test.skip(!process.env.PLAYWRIGHT_ADMIN_USER, "set PLAYWRIGHT_ADMIN_USER/PASSWORD to run");

  test("login page loads and accepts credentials", async ({ page }) => {
    await page.goto("/login");
    await expect(page.locator("html")).toHaveAttribute("lang", /en|fa/);
    await expect(
      page.getByRole("heading", { name: /sign in|ورود/i }),
    ).toBeVisible();

    await page.getByLabel(/username|نام کاربری/i).fill(process.env.PLAYWRIGHT_ADMIN_USER!);
    await page.getByLabel(/^password$|^رمز/i).fill(process.env.PLAYWRIGHT_ADMIN_PASSWORD ?? "");
    await page.getByRole("button", { name: /sign in|ورود/i }).click();

    await expect(page).toHaveURL(/dashboard/, { timeout: 30_000 });
  });
});
