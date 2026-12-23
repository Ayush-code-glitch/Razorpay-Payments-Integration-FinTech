import "dotenv/config";
import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  scrypt as scryptCallback,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";
import { join } from "node:path";
import { db, withTransaction } from "./db.js";
import { gateway } from "./gateway.js";

const scrypt = promisify(scryptCallback);
const app = express();
const port = Number(process.env.PORT ?? 3000);
const isProduction = process.env.NODE_ENV === "production";

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      ...helmet.contentSecurityPolicy.getDefaultDirectives(),
      "script-src": ["'self'", "https://checkout.razorpay.com"],
      "frame-src": ["'self'", "https://api.razorpay.com", "https://checkout.razorpay.com"],
      "connect-src": ["'self'", "https://api.razorpay.com", "https://lumberjack.razorpay.com"],
    },
  },
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Try again later." },
});

function hashToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

function equalHex(left, right) {
  if (!/^[a-f0-9]{64}$/i.test(left ?? "") || !/^[a-f0-9]{64}$/i.test(right ?? "")) return false;
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function sendError(res, status, message) {
  return res.status(status).json({ error: message });
}

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

function setSessionCookie(res, token) {
  res.cookie("session", token, {
    httpOnly: true,
    secure: isProduction,
    sameSite: "strict",
    path: "/",
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

function clearSessionCookie(res) {
  res.clearCookie("session", {
    httpOnly: true,
    secure: isProduction,
    sameSite: "strict",
    path: "/",
  });
}

app.use((req, _res, next) => {
  const token = req.headers.cookie?.split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("session="))
    ?.slice("session=".length);
  if (token) {
    const session = db.prepare(`
      SELECT s.user_id, s.csrf_token, u.email
      FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.expires_at > datetime('now')
    `).get(hashToken(decodeURIComponent(token)));
    if (session) {
      req.user = { id: session.user_id, email: session.email };
      req.csrfToken = session.csrf_token;
    }
  }
  next();
});

app.use("/api", (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});

function requireAuth(req, res, next) {
  if (!req.user) return sendError(res, 401, "Please sign in.");
  next();
}

function requireSameOrigin(req, res, next) {
  const origin = req.get("origin");
  let parsedOrigin;
  try {
    parsedOrigin = new URL(origin);
  } catch {
    return sendError(res, 403, "Request origin could not be verified.");
  }
  if (parsedOrigin.host !== req.get("host") || (isProduction && parsedOrigin.protocol !== "https:")) {
    return sendError(res, 403, "Request origin could not be verified.");
  }
  next();
}

function requireCsrf(req, res, next) {
  const supplied = req.get("x-csrf-token");
  if (!req.csrfToken || !supplied || supplied.length !== req.csrfToken.length
      || !timingSafeEqual(Buffer.from(supplied), Buffer.from(req.csrfToken))) {
    return sendError(res, 403, "Invalid or missing CSRF token.");
  }
  next();
}

function createSession(userId, res) {
  const token = randomBytes(32).toString("base64url");
  const csrfToken = randomBytes(32).toString("base64url");
  db.prepare(`
    INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at)
    VALUES (?, ?, ?, datetime('now', '+7 days'))
  `).run(hashToken(token), userId, csrfToken);
  setSessionCookie(res, token);
  return csrfToken;
}

app.use("/webhooks/razorpay", express.raw({ type: "application/json", limit: "256kb" }));
app.use(express.json({ limit: "32kb" }));

app.get("/api/config", (_req, res) => {
  res.json({ testMode: gateway.testMode, keyId: gateway.keyId });
});

app.get("/api/session", (req, res) => {
  res.json(req.user ? { user: req.user, csrfToken: req.csrfToken } : { user: null });
});

app.post("/api/register", authLimiter, requireSameOrigin, asyncRoute(async (req, res) => {
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = req.body?.password;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return sendError(res, 400, "Enter a valid email address.");
  }
  if (typeof password !== "string" || password.length < 12 || password.length > 128) {
    return sendError(res, 400, "Password must be between 12 and 128 characters.");
  }
  const salt = randomBytes(16).toString("hex");
  const hash = (await scrypt(password, salt, 64)).toString("hex");
  const id = randomUUID();
  try {
    db.prepare("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)").run(id, email, `${salt}:${hash}`);
  } catch (error) {
    if (error.code === "SQLITE_CONSTRAINT_UNIQUE") return sendError(res, 409, "An account with this email already exists.");
    throw error;
  }
  const csrfToken = createSession(id, res);
  res.status(201).json({ user: { id, email }, csrfToken });
}));

app.post("/api/login", authLimiter, requireSameOrigin, asyncRoute(async (req, res) => {
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = req.body?.password;
  const user = db.prepare("SELECT id, email, password_hash FROM users WHERE email = ?").get(email);
  if (typeof password !== "string") return sendError(res, 401, "Email or password is incorrect.");
  const [salt, expected] = user?.password_hash.split(":") ?? ["0".repeat(32), "0".repeat(128)];
  const actual = Buffer.from((await scrypt(password, salt, 64)).toString("hex"));
  const expectedBuffer = Buffer.from(expected);
  if (!user || actual.length !== expectedBuffer.length || !timingSafeEqual(actual, expectedBuffer)) {
    return sendError(res, 401, "Email or password is incorrect.");
  }
  const csrfToken = createSession(user.id, res);
  res.json({ user: { id: user.id, email: user.email }, csrfToken });
}));

app.post("/api/logout", requireAuth, requireCsrf, (req, res) => {
  const token = req.headers.cookie?.split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("session="))
    ?.slice("session=".length);
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(decodeURIComponent(token)));
  clearSessionCookie(res);
  res.status(204).end();
});

app.post("/api/orders", requireAuth, requireCsrf, asyncRoute(async (req, res) => {
  const amount = req.body?.amountPaise;
  const idempotencyKey = req.get("idempotency-key");
  if (!Number.isSafeInteger(amount) || amount < 100 || amount > 50000000) {
    return sendError(res, 400, "Amount must be between ₹1 and ₹500,000.");
  }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(idempotencyKey ?? "")) {
    return sendError(res, 400, "A UUID Idempotency-Key header is required.");
  }

  const existing = db.prepare("SELECT * FROM orders WHERE user_id = ? AND idempotency_key = ?")
    .get(req.user.id, idempotencyKey);
  if (existing) {
    if (existing.amount !== amount) return sendError(res, 409, "This idempotency key was already used with a different amount.");
    if (existing.status === "created" || existing.status === "paid") {
      return res.status(200).json({ orderId: existing.provider_order_id, amount: existing.amount, currency: existing.currency });
    }
    return sendError(res, 409, "This payment attempt cannot be retried safely. Start a new payment attempt.");
  }

  const localId = randomUUID();
  db.prepare(`
    INSERT INTO orders (id, user_id, idempotency_key, amount, currency, status)
    VALUES (?, ?, ?, ?, 'INR', 'creating')
  `).run(localId, req.user.id, idempotencyKey, amount);

  try {
    const providerOrder = await gateway.createOrder({
      amount,
      currency: "INR",
      receipt: idempotencyKey,
    });
    db.prepare("UPDATE orders SET provider_order_id = ?, status = 'created' WHERE id = ?")
      .run(providerOrder.id, localId);
    return res.status(201).json({ orderId: providerOrder.id, amount, currency: "INR" });
  } catch (error) {
    db.prepare("UPDATE orders SET status = 'unknown' WHERE id = ?").run(localId);
    console.error("Razorpay order creation failed:", error.message);
    return sendError(res, 502, "Could not confirm order creation. Start a new payment attempt; do not retry this request.");
  }
}));

async function verifyPaymentForUser(userId, providerOrderId, paymentId, signature) {
  const order = db.prepare(`
    SELECT * FROM orders WHERE provider_order_id = ? AND user_id = ?
  `).get(providerOrderId, userId);
  if (!order) return { error: "Order not found." };
  if (!/^[a-f0-9]{64}$/i.test(signature ?? "")) return { error: "Payment signature is invalid." };
  const expected = createHmac("sha256", process.env.RAZORPAY_KEY_SECRET ?? "test_secret")
    .update(`${providerOrderId}|${paymentId}`)
    .digest("hex");
  if (!equalHex(expected, signature)) return { error: "Payment signature is invalid." };

  const providerPayment = await gateway.fetchPayment(paymentId);
  if (providerPayment.order_id !== providerOrderId
      || providerPayment.amount !== order.amount
      || providerPayment.currency !== order.currency
      || !["authorized", "captured"].includes(providerPayment.status)) {
    return { error: "Payment details do not match this order." };
  }
  const captured = providerPayment.status === "captured"
    ? providerPayment
    : await gateway.capturePayment(paymentId, order.amount, order.currency);
  if (captured.status !== "captured" && captured.captured !== true) {
    return { error: "Payment could not be captured. Check payment history before retrying." };
  }

  withTransaction(() => {
    const paymentLocalId = randomUUID();
    db.prepare(`
      INSERT INTO payments (id, order_id, provider_payment_id, amount, currency, status)
      VALUES (?, ?, ?, ?, ?, 'captured')
      ON CONFLICT(provider_payment_id) DO UPDATE SET status = 'captured', updated_at = datetime('now')
    `).run(paymentLocalId, order.id, paymentId, order.amount, order.currency);
    db.prepare("UPDATE orders SET status = 'paid' WHERE id = ?").run(order.id);
  });
  return { success: true };
}

app.post("/api/payments/verify", requireAuth, requireCsrf, asyncRoute(async (req, res) => {
  const { razorpay_order_id: orderId, razorpay_payment_id: paymentId, razorpay_signature: signature } = req.body ?? {};
  if (typeof orderId !== "string" || typeof paymentId !== "string" || typeof signature !== "string") {
    return sendError(res, 400, "Payment verification data is incomplete.");
  }
  const result = await verifyPaymentForUser(req.user.id, orderId, paymentId, signature);
  if (result.error) return sendError(res, 400, result.error);
  res.json({ status: "captured" });
}));

app.post("/api/test/payments/complete", requireAuth, requireCsrf, asyncRoute(async (req, res) => {
  if (!gateway.testMode || process.env.NODE_ENV !== "test") return sendError(res, 404, "Not found.");
  const order = db.prepare("SELECT * FROM orders WHERE provider_order_id = ? AND user_id = ?")
    .get(req.body?.orderId, req.user.id);
  if (!order || order.status !== "created") return sendError(res, 404, "Order not found.");
  const paymentId = gateway.createTestPayment(order);
  const signature = createHmac("sha256", "test_secret")
    .update(`${order.provider_order_id}|${paymentId}`)
    .digest("hex");
  const result = await verifyPaymentForUser(req.user.id, order.provider_order_id, paymentId, signature);
  if (result.error) return sendError(res, 400, result.error);
  res.json({ status: "captured" });
}));

app.get("/api/history", requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT o.id AS order_id, o.provider_order_id, o.amount, o.currency, o.status AS order_status,
           o.created_at, p.id AS payment_id, p.provider_payment_id, p.status AS payment_status,
           p.amount AS paid_amount
    FROM orders o LEFT JOIN payments p ON p.order_id = o.id
    WHERE o.user_id = ? ORDER BY o.created_at DESC
  `).all(req.user.id);
  const refunds = db.prepare(`
    SELECT r.id, r.payment_id, r.provider_refund_id, r.amount, r.status, r.created_at
    FROM refunds r WHERE r.user_id = ? ORDER BY r.created_at DESC
  `).all(req.user.id);
  const refundsByPayment = new Map();
  for (const refund of refunds) {
    if (!refundsByPayment.has(refund.payment_id)) refundsByPayment.set(refund.payment_id, []);
    refundsByPayment.get(refund.payment_id).push(refund);
  }
  res.json({
    payments: rows.map((row) => ({
      ...row,
      refunds: row.payment_id ? refundsByPayment.get(row.payment_id) ?? [] : [],
    })),
  });
});

app.post("/api/payments/:paymentId/refunds", requireAuth, requireCsrf, asyncRoute(async (req, res) => {
  const idempotencyKey = req.get("idempotency-key");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(idempotencyKey ?? "")) {
    return sendError(res, 400, "A UUID Idempotency-Key header is required.");
  }
  const payment = db.prepare(`
    SELECT p.*, o.user_id FROM payments p JOIN orders o ON o.id = p.order_id
    WHERE p.id = ? AND o.user_id = ?
  `).get(req.params.paymentId, req.user.id);
  if (!payment || payment.status !== "captured") return sendError(res, 404, "Captured payment not found.");

  const existing = db.prepare("SELECT * FROM refunds WHERE user_id = ? AND idempotency_key = ?")
    .get(req.user.id, idempotencyKey);
  if (existing) {
    if (existing.payment_id !== payment.id || (req.body?.amountPaise !== undefined && existing.amount !== req.body.amountPaise)) {
      return sendError(res, 409, "This idempotency key was already used for a different refund request.");
    }
    return res.status(200).json({ refundId: existing.provider_refund_id, amountPaise: existing.amount, status: existing.status });
  }

  const amount = req.body?.amountPaise;
  const activeRefunds = db.prepare(`
    SELECT COALESCE(SUM(amount), 0) AS total FROM refunds
    WHERE payment_id = ? AND status IN ('creating', 'pending', 'processed', 'unknown')
  `).get(payment.id).total;
  const refundAmount = amount === undefined ? payment.amount - activeRefunds : amount;
  if (!Number.isSafeInteger(refundAmount) || refundAmount <= 0 || refundAmount + activeRefunds > payment.amount) {
    return sendError(res, 400, "Refund amount exceeds the unrefunded captured amount.");
  }

  const refundLocalId = randomUUID();
  try {
    withTransaction(() => {
      const current = db.prepare(`
        SELECT COALESCE(SUM(amount), 0) AS total FROM refunds
        WHERE payment_id = ? AND status IN ('creating', 'pending', 'processed', 'unknown')
      `).get(payment.id).total;
      if (current + refundAmount > payment.amount) throw new Error("REFUND_LIMIT");
      db.prepare(`
        INSERT INTO refunds (id, payment_id, user_id, idempotency_key, amount, status)
        VALUES (?, ?, ?, ?, ?, 'creating')
      `).run(refundLocalId, payment.id, req.user.id, idempotencyKey, refundAmount);
    });
  } catch (error) {
    if (error.message === "REFUND_LIMIT") return sendError(res, 409, "Another refund request used the remaining refundable balance.");
    if (error.code === "SQLITE_CONSTRAINT_UNIQUE") return sendError(res, 409, "This refund attempt already exists.");
    throw error;
  }

  try {
    const providerRefund = await gateway.createRefund(payment.provider_payment_id, refundAmount, idempotencyKey);
    const status = providerRefund.status === "processed" ? "processed"
      : providerRefund.status === "failed" ? "failed" : "pending";
    db.prepare("UPDATE refunds SET provider_refund_id = ?, status = ? WHERE id = ?")
      .run(providerRefund.id, status, refundLocalId);
    res.status(201).json({ refundId: providerRefund.id, amountPaise: refundAmount, status });
  } catch (error) {
    db.prepare("UPDATE refunds SET status = 'unknown' WHERE id = ?").run(refundLocalId);
    console.error("Razorpay refund creation failed:", error.message);
    sendError(res, 502, "Refund status is unknown. Check payment history and the Razorpay Dashboard before retrying.");
  }
}));

function findOrderByProviderId(providerOrderId) {
  const order = db.prepare("SELECT * FROM orders WHERE provider_order_id = ?").get(providerOrderId);
  if (!order) throw new Error(`Webhook references unknown order ${providerOrderId}.`);
  return order;
}

function handleWebhookEvent(event) {
  const entity = event.payload?.payment?.entity ?? event.payload?.refund?.entity;
  if (!entity) return;

  if (["payment.captured", "payment.authorized", "payment.failed"].includes(event.event)) {
    const order = findOrderByProviderId(entity.order_id);
    const paymentId = entity.id;
    const localId = db.prepare("SELECT id FROM payments WHERE provider_payment_id = ?").get(paymentId)?.id ?? randomUUID();
    const status = event.event === "payment.captured" ? "captured"
      : event.event === "payment.authorized" ? "authorized" : "failed";
    db.prepare(`
      INSERT INTO payments (id, order_id, provider_payment_id, amount, currency, status)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(provider_payment_id) DO UPDATE SET
        status = CASE
          WHEN payments.status = 'captured' OR excluded.status = 'captured' THEN 'captured'
          WHEN payments.status = 'failed' OR excluded.status = 'failed' THEN 'failed'
          ELSE 'authorized'
        END,
        updated_at = datetime('now')
    `).run(localId, order.id, paymentId, entity.amount, entity.currency ?? "INR", status);
    if (status === "captured") db.prepare("UPDATE orders SET status = 'paid' WHERE id = ?").run(order.id);
    else if (status === "failed") db.prepare("UPDATE orders SET status = 'failed' WHERE id = ? AND status != 'paid'").run(order.id);
    return;
  }

  if (["refund.created", "refund.processed", "refund.failed"].includes(event.event)) {
    const refundId = entity.id;
    const refund = db.prepare("SELECT id FROM refunds WHERE provider_refund_id = ?").get(refundId);
    if (!refund) throw new Error(`Webhook references unknown refund ${refundId}.`);
    const status = event.event === "refund.processed" ? "processed"
      : event.event === "refund.failed" ? "failed" : "pending";
    db.prepare(`
      UPDATE refunds SET status = CASE
        WHEN status = 'processed' OR ? = 'processed' THEN 'processed'
        WHEN status = 'failed' OR ? = 'failed' THEN 'failed'
        ELSE 'pending'
      END WHERE id = ?
    `).run(status, status, refund.id);
  }
}

app.post("/webhooks/razorpay", (req, res) => {
  const body = req.body;
  const signature = req.get("x-razorpay-signature");
  const eventId = req.get("x-razorpay-event-id");
  const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET;
  if (!Buffer.isBuffer(body) || !webhookSecret || !eventId || eventId.length > 255 || !signature) {
    return sendError(res, 400, "Webhook signature, event ID, or secret is missing.");
  }
  const expected = createHmac("sha256", webhookSecret).update(body).digest("hex");
  if (!equalHex(expected, signature)) return sendError(res, 401, "Invalid webhook signature.");
  let event;
  try {
    event = JSON.parse(body.toString("utf8"));
  } catch {
    return sendError(res, 400, "Webhook body is not valid JSON.");
  }
  if (typeof event.event !== "string") return sendError(res, 400, "Webhook event type is missing.");

  try {
    const inserted = withTransaction(() => {
      const result = db.prepare("INSERT OR IGNORE INTO webhook_events (event_id, event_type) VALUES (?, ?)")
        .run(eventId, event.event);
      if (result.changes === 0) return false;
      handleWebhookEvent(event);
      return true;
    });
    return res.status(200).json({ received: true, duplicate: !inserted });
  } catch (error) {
    console.error("Razorpay webhook processing failed:", error.message);
    return sendError(res, 500, "Webhook could not be processed; Razorpay may retry it.");
  }
});

app.use(express.static(join(import.meta.dirname, "..", "public"), { index: "index.html" }));

app.use((error, _req, res, _next) => {
  console.error("Unhandled request error:", error);
  if (res.headersSent) return;
  const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
  const message = status === 413 ? "Request body is too large."
    : status === 400 ? "Request body is invalid."
      : "An unexpected server error occurred.";
  res.status(status).json({ error: message });
});

if (process.env.NODE_ENV !== "test" || process.env.START_TEST_SERVER === "1") {
  app.listen(port, () => console.log(`Payments app listening on http://localhost:${port}`));
}

export { app };
