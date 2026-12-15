import { defineConfig } from "@playwright/test";

// The suite only talks to a local stack. It never creates data: credentials come from E2E_USER and E2E_PASSWORD.
const baseURL = process.env.E2E_BASE_URL || "http://127.0.0.1:5173";
if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?\/?$/.test(baseURL)) {
  throw new Error("Execute os testes apenas contra a pilha local.");
}

export default defineConfig({
  testDir: "./tests",
  workers: 1,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL,
    channel: process.env.PLAYWRIGHT_CHANNEL || undefined,
    viewport: { width: 1440, height: 960 },
    locale: "pt-BR",
    timezoneId: "America/Sao_Paulo",
    screenshot: "only-on-failure",
  },
});
