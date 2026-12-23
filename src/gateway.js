import Razorpay from "razorpay";
import { randomUUID } from "node:crypto";

const testMode = process.env.PAYMENT_GATEWAY === "mock";

if (testMode && process.env.NODE_ENV !== "test") {
  throw new Error("The mock payment gateway is only available when NODE_ENV=test.");
}

function razorpayClient() {
  if (!process.env.RAZORPAY_KEY_ID || !process.env.RAZORPAY_KEY_SECRET) {
    throw new Error("Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET in the environment.");
  }
  if (!process.env.RAZORPAY_KEY_ID.startsWith("rzp_test_")) {
    throw new Error("This integration only permits Razorpay Test mode API keys.");
  }
  return new Razorpay({
    key_id: process.env.RAZORPAY_KEY_ID,
    key_secret: process.env.RAZORPAY_KEY_SECRET,
  });
}

const testPayments = new Map();

export const gateway = {
  testMode,
  keyId: testMode ? "rzp_test_automated" : process.env.RAZORPAY_KEY_ID ?? "",

  async createOrder({ amount, currency, receipt }) {
    if (testMode) {
      return { id: `order_test_${randomUUID().replaceAll("-", "")}`, amount, currency, receipt };
    }
    return razorpayClient().orders.create({ amount, currency, receipt });
  },

  async fetchPayment(paymentId) {
    if (testMode) {
      const payment = testPayments.get(paymentId);
      if (!payment) throw new Error("Test payment was not found.");
      return payment;
    }
    return razorpayClient().payments.fetch(paymentId);
  },

  async capturePayment(paymentId, amount, currency) {
    if (testMode) {
      const payment = testPayments.get(paymentId);
      if (!payment) throw new Error("Test payment was not found.");
      payment.status = "captured";
      payment.captured = true;
      return payment;
    }
    return razorpayClient().payments.capture(paymentId, amount, currency);
  },

  async createRefund(paymentId, amount, idempotencyKey) {
    if (testMode) {
      return { id: `rfnd_test_${randomUUID().replaceAll("-", "")}`, payment_id: paymentId, amount, status: "processed", idempotency_key: idempotencyKey };
    }
    return razorpayClient().payments.refund(paymentId, { amount, notes: { request_id: idempotencyKey } });
  },

  createTestPayment(order) {
    if (!testMode) throw new Error("Test payment completion is disabled.");
    const paymentId = `pay_test_${randomUUID().replaceAll("-", "")}`;
    testPayments.set(paymentId, {
      id: paymentId,
      order_id: order.provider_order_id,
      amount: order.amount,
      currency: order.currency,
      status: "authorized",
      captured: false,
    });
    return paymentId;
  },
};
