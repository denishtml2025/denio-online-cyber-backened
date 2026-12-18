
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const axios = require("axios");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;

const PAYHERO_BASE = "https://backend.payhero.co.ke/api/v2";

// MIDDLEWARE
app.use(helmet());

app.use(cors({
  origin: process.env.FRONTEND_ORIGIN || "*"
}));

app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// DATABASE
if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true"
    ? { rejectUnauthorized: false }
    : false
});

app.locals.pool = pool;

// PHONE NUMBER NORMALIZATION
function normalizePhone(value) {
  let phone = String(value || "").replace(/[\s+-]/g, "");

  if (phone.startsWith("254")) {
    phone = "0" + phone.slice(3);
  }

  if (/^[17]\d{8}$/.test(phone)) {
    phone = "0" + phone;
  }

  return /^0[17]\d{8}$/.test(phone) ? phone : null;
}

// PAYHERO AUTHENTICATION
function payheroHeaders() {
  const token =
    process.env.CYBER_PAYHERO_AUTH_TOKEN ||
    process.env.CYBER_PAYHERO_BASIC_TOKEN;

  if (!token) {
    throw new Error("Cyber PayHero authentication token is missing.");
  }

  return {
    Authorization: `Basic ${token}`,
    "Content-Type": "application/json"
  };
}

// CALLBACK SECRET COMPARISON
function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));

  return aa.length === bb.length &&
    crypto.timingSafeEqual(aa, bb);
}

// DATABASE TABLE
async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_payments (
      id UUID PRIMARY KEY,
      external_reference VARCHAR(100) UNIQUE NOT NULL,
      phone VARCHAR(16) NOT NULL,
      customer_name VARCHAR(120),
      amount INTEGER NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
      payhero_reference TEXT,
      mpesa_receipt TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  console.log("Cyber payment database initialized.");
}

// HOME
app.get("/", (req, res) => {
  res.json({
    success: true,
    service: "DENIO TECHNOLOGIES Cyber Backend",
    message: "Cyber backend is running."
  });
});

// HEALTH CHECK
app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      success: true,
      database: "connected",
      service: "cyber-backend"
    });
  } catch (error) {
    console.error("Health check:", error.message);

    res.status(500).json({
      success: false,
      message: "Database connection failed."
    });
  }
});

// START CYBER M-PESA PAYMENT
app.post("/api/payments/start", async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);
    const amount = Number(req.body.amount);

    const customerName = String(
      req.body.customerName || "Cyber Customer"
    ).trim().slice(0, 120);

    if (!phone) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid Kenyan M-Pesa number."
      });
    }

    if (
      !Number.isSafeInteger(amount) ||
      amount < 1 ||
      amount > 100000
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid payment amount."
      });
    }

    if (
      !process.env.CYBER_PAYHERO_CHANNEL_ID ||
      !process.env.CYBER_BASE_URL ||
      !process.env.CYBER_CALLBACK_SECRET
    ) {
      return res.status(503).json({
        success: false,
        message: "Cyber payment settings are incomplete."
      });
    }

    const id = crypto.randomUUID();
    const externalReference = `DENIO-CYBER-${id}`;

    await pool.query(
      `INSERT INTO cyber_payments
       (id, external_reference, phone, customer_name, amount)
       VALUES ($1, $2, $3, $4, $5)`,
      [id, externalReference, phone, customerName, amount]
    );

    const baseUrl = process.env.CYBER_BASE_URL.replace(/\/$/, "");

    const callbackUrl =
      `${baseUrl}/api/payments/payhero-callback` +
      `?key=${encodeURIComponent(process.env.CYBER_CALLBACK_SECRET)}`;

    let response;

    try {
      response = await axios.post(
        `${PAYHERO_BASE}/payments`,
        {
          amount,
          phone_number: phone,
          channel_id: Number(process.env.CYBER_PAYHERO_CHANNEL_ID),
          provider: "m-pesa",
          external_reference: externalReference,
          customer_name: customerName,
          callback_url: callbackUrl
        },
        {
          headers: payheroHeaders(),
          timeout: 25000
        }
      );
    } catch (error) {
      console.error(
        "Cyber PayHero initiation error:",
        error.response?.data || error.message
      );

      await pool.query(
        `UPDATE cyber_payments
         SET status = 'FAILED', updated_at = NOW()
         WHERE id = $1`,
        [id]
      );

      return res.status(502).json({
        success: false,
        message:
          error.response?.data?.message ||
          error.response?.data?.error ||
          "Could not start M-Pesa payment."
      });
    }

    const data = response.data || {};

    if (!data.reference) {
      console.error("PayHero response missing reference:", data);

      return res.status(502).json({
        success: false,
        message: "PayHero did not return a payment reference."
      });
    }

    await pool.query(
      `UPDATE cyber_payments
       SET payhero_reference = $2, updated_at = NOW()
       WHERE id = $1`,
      [id, String(data.reference)]
    );

    res.status(202).json({
      success: true,
      paymentId: id,
      status: "PENDING",
      message: "M-Pesa payment request sent to your phone."
    });

  } catch (error) {
    console.error("Payment start error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not start payment."
    });
  }
});

// CHECK PAYMENT STATUS
app.get("/api/payments/:id", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, amount, status, phone, created_at
       FROM cyber_payments
       WHERE id = $1`,
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        success: false,
        message: "Payment not found."
      });
    }

    res.json({
      success: true,
      payment: result.rows[0]
    });

  } catch (error) {
    console.error("Payment status error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not check payment status."
    });
  }
});

// VERIFY PAYMENT DIRECTLY WITH PAYHERO
async function verifyCyberPayment(payment) {
  if (!payment.payhero_reference) return payment;

  const url =
    `${PAYHERO_BASE}/transaction-status?reference=` +
    encodeURIComponent(payment.payhero_reference);

  const response = await axios.get(url, {
    headers: payheroHeaders(),
    timeout: 15000
  });

  const data = response.data || {};
  const status = String(data.status || "").toUpperCase();

  if (status === "SUCCESS") {
    const paidPhone = normalizePhone(
      data.phone_number || data.phone || ""
    );

    const paidAmount = Number(data.amount);

    if (
      paidPhone !== payment.phone ||
      paidAmount !== payment.amount
    ) {
      throw new Error("Payment details do not match.");
    }

    const receipt =
      data.provider_reference ||
      data.third_party_reference ||
      null;

    await pool.query(
      `UPDATE cyber_payments
       SET status = 'SUCCESS',
           mpesa_receipt = $2,
           updated_at = NOW()
       WHERE id = $1 AND status = 'PENDING'`,
      [payment.id, receipt]
    );

  } else if (status === "FAILED") {
    await pool.query(
      `UPDATE cyber_payments
       SET status = 'FAILED', updated_at = NOW()
       WHERE id = $1 AND status = 'PENDING'`,
      [payment.id]
    );
  }

  const updated = await pool.query(
    "SELECT * FROM cyber_payments WHERE id = $1",
    [payment.id]
  );

  return updated.rows[0];
}

// CYBER PAYHERO CALLBACK
app.post("/api/payments/payhero-callback", async (req, res) => {
  try {
    const secret = process.env.CYBER_CALLBACK_SECRET;

    if (
      !secret ||
      !safeEqual(req.query.key, secret)
    ) {
      return res.status(401).json({
        message: "Unauthorized callback."
      });
    }

    const body = req.body || {};
    const details = body.response || {};

    const externalReference = String(
      details.User_Reference ||
      details.external_reference ||
      body.external_reference ||
      body.user_reference ||
      body.User_Reference ||
      ""
    );

    if (!externalReference.startsWith("DENIO-CYBER-")) {
      return res.status(400).json({
        message: "Invalid cyber payment reference."
      });
    }

    const result = await pool.query(
      `SELECT * FROM cyber_payments
       WHERE external_reference = $1 LIMIT 1`,
      [externalReference]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        message: "Cyber payment not found."
      });
    }

    const payment = result.rows[0];

    if (
      payment.status === "PENDING" &&
      payment.payhero_reference
    ) {
      await verifyCyberPayment(payment);
    }

    return res.json({
      received: true,
      system: "cyber"
    });

  } catch (error) {
    console.error(
      "Cyber callback error:",
      error.response?.data || error.message
    );

    return res.status(500).json({
      message: "Cyber callback processing failed."
    });
  }
});

// START SERVER
async function startServer() {
  try {
    await initDatabase();

    app.listen(PORT, () => {
      console.log(
        `DENIO TECHNOLOGIES Cyber Backend running on port ${PORT}`
      );
    });

  } catch (error) {
    console.error("Backend startup failed:", error);
    process.exit(1);
  }
}

startServer();
