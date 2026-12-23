import { test, expect } from "@playwright/test";
import { createHmac, randomUUID } from "node:crypto";

async function createAccount(page) {
  await page.goto("/");
  await page.getByLabel("Email address").fill(`shop-${randomUUID()}@example.test`);
  await page.getByLabel("Password").fill("correct-horse-battery-staple");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "Your repayments" })).toBeVisible();
}

test("shop owner pays, sees history, refunds, and safely replays a webhook", async ({ page }) => {
  await createAccount(page);
  await expect(page.getByText("Automated test mode")).toBeVisible();

  await page.getByLabel("Amount (INR)").fill("1250");
  await page.getByRole("button", { name: "Continue to payment" }).click();
  await expect(page.getByText("Test payment captured. No money moved.")).toBeVisible();
  await expect(page.getByRole("cell", { name: "₹1,250.00", exact: true })).toBeVisible();
  await expect(page.getByText("captured", { exact: true })).toBeVisible();

  const history = await page.request.get("/api/history");
  const { payments } = await history.json();
  expect(payments).toHaveLength(1);
  const payment = payments[0];
  expect(payment.payment_status).toBe("captured");

  const event = {
    event: "payment.captured",
    payload: {
      payment: {
        entity: {
          id: payment.provider_payment_id,
          order_id: payment.provider_order_id,
          amount: payment.amount,
          currency: payment.currency,
          status: "captured",
        },
      },
    },
  };
  const body = JSON.stringify(event);
  const signature = createHmac("sha256", "test_webhook_secret").update(body).digest("hex");
  const eventId = `evt_${randomUUID()}`;
  const sendWebhook = () => page.request.post("/webhooks/razorpay", {
    data: body,
    headers: {
      "Content-Type": "application/json",
      "X-Razorpay-Signature": signature,
      "X-Razorpay-Event-Id": eventId,
    },
  });
  const firstWebhook = await sendWebhook();
  const repeatedWebhook = await sendWebhook();
  expect(firstWebhook.status()).toBe(200);
  expect((await firstWebhook.json()).duplicate).toBe(false);
  expect(repeatedWebhook.status()).toBe(200);
  expect((await repeatedWebhook.json()).duplicate).toBe(true);

  const failedEvent = {
    ...event,
    event: "payment.failed",
    payload: {
      payment: {
        entity: { ...event.payload.payment.entity, status: "failed" },
      },
    },
  };
  const failedBody = JSON.stringify(failedEvent);
  const failedSignature = createHmac("sha256", "test_webhook_secret").update(failedBody).digest("hex");
  const lateFailure = await page.request.post("/webhooks/razorpay", {
    data: failedBody,
    headers: {
      "Content-Type": "application/json",
      "X-Razorpay-Signature": failedSignature,
      "X-Razorpay-Event-Id": `evt_${randomUUID()}`,
    },
  });
  expect(lateFailure.status()).toBe(200);
  const afterLateEvent = await page.request.get("/api/history");
  expect((await afterLateEvent.json()).payments[0].payment_status).toBe("captured");

  let refundRequest;
  page.on("request", async (request) => {
    if (request.url().includes(`/api/payments/${payment.payment_id}/refunds`)) {
      refundRequest = {
        headers: await request.allHeaders(),
        body: request.postData(),
      };
    }
  });
  await page.getByRole("button", { name: "Refund ₹1,250.00" }).click();
  await expect(page.getByText("₹1,250.00 · processed")).toBeVisible();
  await expect(page.getByText("Refund", { exact: true })).toHaveCount(0);

  const repeatedRefund = await page.request.post(`/api/payments/${payment.payment_id}/refunds`, {
    headers: refundRequest.headers,
    data: refundRequest.body,
  });
  expect(repeatedRefund.status()).toBe(200);

  const finalHistory = await page.request.get("/api/history");
  const finalPayments = (await finalHistory.json()).payments;
  expect(finalPayments).toHaveLength(1);
  expect(finalPayments[0].refunds).toHaveLength(1);
  expect(finalPayments[0].refunds[0].status).toBe("processed");
});

test("reuses an order for a matching idempotency key and rejects mismatched payloads", async ({ page }) => {
  await createAccount(page);
  const sessionResponse = await page.request.get("/api/session");
  const { csrfToken } = await sessionResponse.json();
  const idempotencyKey = randomUUID();
  const headers = {
    "Content-Type": "application/json",
    "X-CSRF-Token": csrfToken,
    "Idempotency-Key": idempotencyKey,
    Origin: "http://127.0.0.1:4179",
  };
  const createOrder = (amountPaise) => page.request.post("/api/orders", {
    headers,
    data: { amountPaise },
  });
  const first = await createOrder(25000);
  const repeat = await createOrder(25000);
  const mismatch = await createOrder(50000);

  expect(first.status()).toBe(201);
  expect(repeat.status()).toBe(200);
  expect((await first.json()).orderId).toBe((await repeat.json()).orderId);
  expect(mismatch.status()).toBe(409);
});

test("rejects a webhook with an invalid signature", async ({ request }) => {
  const response = await request.post("/webhooks/razorpay", {
    data: JSON.stringify({ event: "payment.captured", payload: {} }),
    headers: {
      "Content-Type": "application/json",
      "X-Razorpay-Signature": "0".repeat(64),
      "X-Razorpay-Event-Id": `evt_${randomUUID()}`,
    },
  });
  expect(response.status()).toBe(401);
});
