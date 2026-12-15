import { expect, test } from "@playwright/test";

// Os testes usam um usuário real do backend local. Nenhum dado é semeado pela suíte.
const user = process.env.E2E_USER || "";
const password = process.env.E2E_PASSWORD || "";

test("A tela de acesso não oferece demonstração", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Entrar" })).toBeVisible();
  await expect(page.getByText("Acessar demonstração")).toHaveCount(0);
});

test.describe("Telemetria ao vivo", () => {
  test.skip(
    !user || !password,
    "Defina E2E_USER e E2E_PASSWORD para testar com um usuário real.",
  );

  test("Entra e abre a telemetria ao vivo do host", async ({ page }) => {
    await page.goto("/");
    await page.getByPlaceholder("Usuário").fill(user);
    await page.getByLabel("Senha").fill(password);
    await page.getByRole("button", { name: "Entrar" }).click();
    await page.goto("/#live");
    await expect(
      page.getByRole("heading", { level: 1, name: "Telemetria ao vivo" }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Entrar" })).toHaveCount(0);
  });
});
