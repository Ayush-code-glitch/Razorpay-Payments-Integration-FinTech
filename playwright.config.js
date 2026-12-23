import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  retries: 0,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:4179",
    browserName: "chromium",
    headless: true,
    trace: "retain-on-failure",
  },
  webServer: {
    command: "npm start",
    url: "http://127.0.0.1:4179",
    reuseExistingServer: false,
    timeout: 30_000,
    env: {
      NODE_ENV: "test",
      START_TEST_SERVER: "1",
      PAYMENT_GATEWAY: "mock",
      RAZORPAY_WEBHOOK_SECRET: "test_webhook_secret",
      PORT: "4179",
      DATABASE_PATH: "./data/playwright.sqlite",
    },
  },
});
