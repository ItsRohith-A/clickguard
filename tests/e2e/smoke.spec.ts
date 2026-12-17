import { expect, test } from "@playwright/test";

const PAGES = [
  "overview",
  "incidents",
  "processes",
  "network",
  "secrets",
  "persistence",
  "scan",
  "protection",
  "activity",
  "tools",
  "settings",
];

test.describe("ClickGuard desktop web shell E2E", () => {
  for (const mode of ["dark", "light"] as const) {
    test(`renders every page cleanly in Exon ${mode} mode with no console errors`, async ({ page }) => {
      const errors: string[] = [];
      page.on("pageerror", (err) => errors.push(err.message));
      page.on("console", (msg) => {
        if (msg.type() === "error") errors.push(msg.text());
      });

      for (const p of PAGES) {
        await page.goto(`/?page=${p}&theme=exon&mode=${mode}`, { waitUntil: "domcontentloaded" });
        await expect(page.locator("main")).toBeVisible();
        await page.waitForTimeout(200);
      }

      expect(errors).toEqual([]);
    });
  }

  test("contains an open incident through confirmation dialog", async ({ page }) => {
    await page.goto("/?page=incidents&theme=exon&mode=dark");
    const containBtn = page.getByRole("button", { name: "Contain", exact: true }).first();
    await expect(containBtn).toBeVisible();
    await containBtn.click();

    const dlg = page.locator('[role="alertdialog"], [role="dialog"]');
    await expect(dlg).toBeVisible();
    await dlg.getByRole("button", { name: "Contain now", exact: true }).click();
    await expect(page.getByText(/contained/i).first()).toBeVisible({ timeout: 5000 });
  });

  test("opens vault project drawer and reveals a masked key", async ({ page }) => {
    await page.goto("/?page=secrets&theme=exon&mode=dark");
    const projBtn = page.getByRole("button", { name: /billing-service/i });
    await expect(projBtn).toBeVisible();
    await projBtn.click();

    await expect(page.getByText("STRIPE_SECRET_KEY", { exact: true })).toBeVisible();
    const revealBtn = page.getByRole("button", { name: /Reveal STRIPE_SECRET_KEY/i });
    await revealBtn.click();
    await expect(page.getByText("demo_masked_only_never_real_key")).toBeVisible();
  });

  test("launches and steps through first-run onboarding wizard", async ({ page }) => {
    await page.goto("/?page=settings&wizard=1&theme=exon&mode=dark");
    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText("Welcome to ClickGuard")).toBeVisible();
    await dialog.getByRole("button", { name: /Next/i }).click();
    await expect(dialog.getByText("2. Install the clickguard CLI command")).toBeVisible();
    await dialog.getByRole("button", { name: "Skip setup", exact: true }).click();
    await expect(dialog).toBeHidden();
  });
});
