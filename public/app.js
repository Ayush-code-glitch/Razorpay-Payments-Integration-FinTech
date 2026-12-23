const notice = document.querySelector("#notice");
const authPanel = document.querySelector("#auth-panel");
const dashboard = document.querySelector("#dashboard");
const authForm = document.querySelector("#auth-form");
const authHeading = document.querySelector("#auth-heading");
const authCopy = document.querySelector("#auth-copy");
const authSubmit = document.querySelector("#auth-submit");
const passwordInput = document.querySelector("#password");
const loginTab = document.querySelector("#login-tab");
const registerTab = document.querySelector("#register-tab");
const logoutButton = document.querySelector("#logout-button");
const paymentForm = document.querySelector("#payment-form");
const payButton = document.querySelector("#pay-button");
const historyRows = document.querySelector("#history-rows");
const emptyHistory = document.querySelector("#empty-history");
const testModeNote = document.querySelector("#gateway-note");

let csrfToken = "";
let config;
let isLogin = false;
let noticeTimer;

function showNotice(message, isError = false) {
  window.clearTimeout(noticeTimer);
  notice.textContent = message;
  notice.classList.toggle("error", isError);
  notice.classList.remove("hidden");
  noticeTimer = window.setTimeout(() => notice.classList.add("hidden"), 5000);
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers ?? {});
  if (options.body && !(options.body instanceof FormData)) headers.set("Content-Type", "application/json");
  if (csrfToken && options.method && options.method !== "GET") headers.set("X-CSRF-Token", csrfToken);
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  if (response.status === 204) return null;
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? "The request failed.");
  return result;
}

function setAuthMode(login) {
  isLogin = login;
  loginTab.classList.toggle("active", login);
  registerTab.classList.toggle("active", !login);
  loginTab.setAttribute("aria-selected", String(login));
  registerTab.setAttribute("aria-selected", String(!login));
  authHeading.textContent = login ? "Welcome back" : "Welcome to Mamo";
  authCopy.textContent = login ? "Sign in to continue to your repayment space." : "Create an account to manage your repayments.";
  authSubmit.textContent = login ? "Sign in" : "Create account";
  passwordInput.autocomplete = login ? "current-password" : "new-password";
  passwordInput.minLength = login ? 1 : 12;
}

function showDashboard() {
  authPanel.classList.add("hidden");
  dashboard.classList.remove("hidden");
  logoutButton.classList.remove("hidden");
  testModeNote.classList.toggle("hidden", !config.testMode);
}

function showAuth() {
  authPanel.classList.remove("hidden");
  dashboard.classList.add("hidden");
  logoutButton.classList.add("hidden");
}

function formatAmount(amount) {
  return new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 2 }).format(amount / 100);
}

function formatDate(value) {
  return new Intl.DateTimeFormat("en-IN", { day: "2-digit", month: "short", year: "numeric" }).format(new Date(`${value.replace(" ", "T")}Z`));
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function loadHistory() {
  const { payments } = await api("/api/history");
  historyRows.replaceChildren();
  emptyHistory.classList.toggle("hidden", payments.length > 0);
  for (const payment of payments) {
    const row = document.createElement("tr");
    const amount = element("td", "amount-cell", formatAmount(payment.amount));
    const date = element("td", "", formatDate(payment.created_at));
    const status = element("td");
    status.append(element("span", `status status-${payment.payment_status ?? payment.order_status}`, payment.payment_status ?? payment.order_status));
    const refundCell = element("td");
    const refundList = element("div", "refund-list");
    for (const refund of payment.refunds) {
      refundList.append(element("span", `refund-label status status-${refund.status}`, `${formatAmount(refund.amount)} · ${refund.status}`));
    }
    if (payment.payment_id && payment.payment_status === "captured"
        && payment.refunds.every((refund) => refund.status === "processed" || refund.status === "failed")
        && payment.refunds.reduce((sum, refund) => refund.status === "failed" ? sum : sum + refund.amount, 0) < payment.paid_amount) {
      const refundButton = element("button", "button button-quiet refund-button", "Refund");
      refundButton.type = "button";
      refundButton.setAttribute("aria-label", `Refund ${formatAmount(payment.amount)}`);
      refundButton.dataset.paymentId = payment.payment_id;
      refundButton.addEventListener("click", () => requestRefund(payment.payment_id));
      refundList.append(refundButton);
    }
    refundCell.append(refundList);
    row.append(amount, date, status, refundCell, element("td"));
    historyRows.append(row);
  }
}

async function requestRefund(paymentId) {
  const button = [...document.querySelectorAll(".refund-button")].find((item) => item.dataset.paymentId === paymentId);
  if (button) {
    button.disabled = true;
    button.dataset.idempotencyKey ||= crypto.randomUUID();
  }
  try {
    const result = await api(`/api/payments/${encodeURIComponent(paymentId)}/refunds`, {
      method: "POST",
      headers: { "Idempotency-Key": button?.dataset.idempotencyKey ?? crypto.randomUUID() },
      body: JSON.stringify({}),
    });
    showNotice(`Refund ${result.status}: ${formatAmount(result.amountPaise)}.`);
    await loadHistory();
  } catch (error) {
    showNotice(error.message, true);
    try {
      await loadHistory();
    } catch (historyError) {
      showNotice(`${error.message} Payment history could not be refreshed: ${historyError.message}`, true);
    }
  } finally {
    if (button?.isConnected) button.disabled = false;
  }
}

async function loadRazorpayCheckout() {
  if (window.Razorpay) return;
  await new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "https://checkout.razorpay.com/v1/checkout.js";
    script.onload = resolve;
    script.onerror = () => reject(new Error("Could not load Razorpay Checkout. Check your connection and try again."));
    document.head.append(script);
  });
}

async function launchPayment() {
  const value = document.querySelector("#amount").value;
  const amountPaise = Math.round(Number(value) * 100);
  if (!Number.isSafeInteger(amountPaise) || amountPaise < 100 || amountPaise > 50000000) {
    throw new Error("Enter an amount between ₹1 and ₹5,00,000.");
  }

  payButton.disabled = true;
  const order = await api("/api/orders", {
    method: "POST",
    headers: { "Idempotency-Key": crypto.randomUUID() },
    body: JSON.stringify({ amountPaise }),
  });

  if (config.testMode) {
    showNotice("Test order created. Complete the simulated payment to continue.");
    const result = await api("/api/test/payments/complete", {
      method: "POST",
      body: JSON.stringify({ orderId: order.orderId }),
    });
    showNotice(`Test payment ${result.status}. No money moved.`);
    await loadHistory();
    return;
  }

  await loadRazorpayCheckout();
  const checkout = new window.Razorpay({
    key: config.keyId,
    amount: order.amount,
    currency: order.currency,
    name: "Mamo Finance",
    description: "Loan repayment",
    order_id: order.orderId,
    handler: async (response) => {
      try {
        await api("/api/payments/verify", {
          method: "POST",
          body: JSON.stringify(response),
        });
        showNotice("Payment captured successfully.");
      } catch (error) {
        showNotice(error.message, true);
      } finally {
        try {
          await loadHistory();
        } catch (error) {
          showNotice(`Payment history could not be refreshed: ${error.message}`, true);
        }
        payButton.disabled = false;
      }
    },
    modal: { ondismiss: () => { payButton.disabled = false; } },
    theme: { color: "#0c8b58" },
  });
  checkout.open();
}

loginTab.addEventListener("click", () => setAuthMode(true));
registerTab.addEventListener("click", () => setAuthMode(false));

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  authSubmit.disabled = true;
  try {
    const result = await api(isLogin ? "/api/login" : "/api/register", {
      method: "POST",
      body: JSON.stringify({
        email: document.querySelector("#email").value,
        password: passwordInput.value,
      }),
    });
    csrfToken = result.csrfToken;
    passwordInput.value = "";
    showDashboard();
    await loadHistory();
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    authSubmit.disabled = false;
  }
});

paymentForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await launchPayment();
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    payButton.disabled = false;
  }
});

logoutButton.addEventListener("click", async () => {
  try {
    await api("/api/logout", { method: "POST" });
    csrfToken = "";
    showAuth();
  } catch (error) {
    showNotice(error.message, true);
  }
});

document.querySelector("#refresh-history").addEventListener("click", () => {
  loadHistory().catch((error) => showNotice(error.message, true));
});

async function initialize() {
  try {
    config = await api("/api/config");
    const session = await api("/api/session");
    if (session.user) {
      csrfToken = session.csrfToken;
      showDashboard();
      await loadHistory();
    }
  } catch (error) {
    showNotice(error.message, true);
  }
}

initialize();
