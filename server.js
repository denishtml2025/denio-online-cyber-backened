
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

// ======================================
// MIDDLEWARE
// ======================================

app.use(helmet());

app.use(cors({
  origin: process.env.FRONTEND_ORIGIN || "*"
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ======================================
// DATABASE CONNECTION
// ======================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true"
    ? { rejectUnauthorized: false }
    : false
});

pool.on("error", (error) => {
  console.error("Unexpected database error:", error.message);
});

// ======================================
// HELPERS
// ======================================

function normalizePhone(value) {
  let phone = String(value || "").replace(/\D/g, "");

  if (phone.startsWith("254")) {
    phone = "0" + phone.slice(3);
  }

  if (/^[17]\d{8}$/.test(phone)) {
    phone = "0" + phone;
  }

  if (!/^0[17]\d{8}$/.test(phone)) {
    throw new Error("Invalid Kenyan phone number.");
  }

  return phone;
}

function safeEqual(a, b) {
  const first = Buffer.from(String(a || ""));
  const second = Buffer.from(String(b || ""));

  return first.length === second.length &&
    crypto.timingSafeEqual(first, second);
}

function getPayHeroHeaders() {
  const token =
    process.env.CYBER_PAYHERO_AUTH_TOKEN ||
    process.env.CYBER_PAYHERO_BASIC_TOKEN;

  if (!token) {
    throw new Error("PayHero authentication is not configured.");
  }

  return {
    Authorization: `Basic ${token}`,
    "Content-Type": "application/json"
  };
}

// ======================================
// SERVICES CATALOGUE
// ======================================

const CYBER_SERVICES = [
  {
    key: "online-applications",
    title: "Online Applications",
    description: "Assistance with online applications and forms.",
    price: 0
  },
  {
    key: "cv-writing",
    title: "CV Writing",
    description: "Professional CV preparation and formatting.",
    price: 0
  },
  {
    key: "typing",
    title: "Typing Services",
    description: "Typing and document preparation.",
    price: 0
  },
  {
    key: "pdf-conversion",
    title: "PDF Conversion",
    description: "PDF conversion and document formatting.",
    price: 0
  },
  {
    key: "graphic-design",
    title: "Graphic Design",
    description: "Posters, logos and business cards.",
    price: 0
  },
  {
    key: "online-registration",
    title: "Online Registration",
    description: "Assistance with online registration.",
    price: 0
  },
  {
    key: "printing",
    title: "Printing Services",
    description: "Document printing services.",
    price: 0
  },
  {
    key: "photocopying",
    title: "Photocopying",
    description: "Document photocopying services.",
    price: 0
  },
  {
    key: "scanning",
    title: "Scanning Services",
    description: "Document scanning and digital copies.",
    price: 0
  },
  {
    key: "research",
    title: "Research Assistance",
    description: "Research and document preparation assistance.",
    price: 0
  }
];

// ======================================
// DATABASE INITIALIZATION
// ======================================

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_payments (
      id UUID PRIMARY KEY,
      external_reference TEXT UNIQUE NOT NULL,
      phone TEXT NOT NULL,
      customer_name TEXT,
      amount NUMERIC(12,2) NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      payhero_reference TEXT,
      mpesa_receipt TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  console.log("Cyber database initialized.");
}

// ======================================
// HOME
// ======================================

app.get("/", (req, res) => {
  res.json({
    success: true,
    business: "DENIO TECHNOLOGIES",
    service: "Online Cyber Café",
    message: "Cyber backend is running."
  });
});

// ======================================
// HEALTH CHECK
// ======================================

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      success: true,
      backend: "running",
      database: "connected"
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      database: "disconnected"
    });
  }
});

// ======================================
// GET SERVICES
// ======================================

app.get("/api/services", (req, res) => {
  res.json({
    success: true,
    services: CYBER_SERVICES
  });
});

// ======================================
// START PAYMENT
// ======================================

app.post("/api/payments/start", async (req, res) => {
  let paymentId;

  try {
    const phone = normalizePhone(req.body.phone);

    const amount = Number(req.body.amount);

    const customerName = String(
      req.body.customerName ||
      req.body.customer_name ||
      "Cyber Customer"
    ).trim();

    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid payment amount."
      });
    }

    if (!process.env.CYBER_PAYHERO_CHANNEL_ID) {
      throw new Error("PayHero channel ID is missing.");
    }

    if (!process.env.CYBER_BASE_URL) {
      throw new Error("Cyber backend URL is missing.");
    }

    if (!process.env.CYBER_CALLBACK_SECRET) {
      throw new Error("Cyber callback secret is missing.");
    }

    paymentId = crypto.randomUUID();

    const externalReference = `DENIO-CYBER-${paymentId}`;

    const callbackUrl =
      `${process.env.CYBER_BASE_URL.replace(/\/$/, "")}` +
      `/api/payments/payhero-callback?key=` +
      encodeURIComponent(process.env.CYBER_CALLBACK_SECRET);

    await pool.query(
      `INSERT INTO cyber_payments
       (id, external_reference, phone, customer_name, amount, status)
       VALUES ($1, $2, $3, $4, $5, 'PENDING')`,
      [
        paymentId,
        externalReference,
        phone,
        customerName,
        amount
      ]
    );

    const response = await axios.post(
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
        headers: getPayHeroHeaders(),
        timeout: 30000
      }
    );

    const payheroReference = response.data?.reference;

    if (!payheroReference) {
      console.error("PayHero response:", response.data);

      throw new Error("PayHero did not return a payment reference.");
    }

    await pool.query(
      `UPDATE cyber_payments
       SET payhero_reference = $1,
           updated_at = NOW()
       WHERE id = $2`,
      [String(payheroReference), paymentId]
    );

    return res.json({
      success: true,
      paymentId,
      status: "PENDING",
      message: "Payment request sent. Check your phone and enter your M-Pesa PIN."
    });

  } catch (error) {
    console.error(
      "Payment initiation error:",
      error.response?.data || error.message
    );

    return res.status(500).json({
      success: false,
      message: error.response?.data?.message ||
        error.message ||
        "Unable to start payment."
    });
  }
});

// ======================================
// VERIFY PAYMENT WITH PAYHERO
// ======================================

async function verifyCyberPayment(payment) {
  if (!payment.payhero_reference) {
    return payment;
  }

  const response = await axios.get(
    `${PAYHERO_BASE}/transaction-status`,
    {
      params: {
        reference: payment.payhero_reference
      },
      headers: getPayHeroHeaders(),
      timeout: 20000
    }
  );

  const data = response.data || {};

  const status = String(
    data.status || ""
  ).toUpperCase();

  if (status === "SUCCESS") {
    const paidAmount = Number(data.amount);

    const paidPhone = normalizePhone(
      data.phone_number ||
      data.phone ||
      payment.phone
    );

    if (paidPhone !== payment.phone) {
      throw new Error("Payment phone number does not match.");
    }

    if (
      Number.isFinite(paidAmount) &&
      paidAmount !== Number(payment.amount)
    ) {
      throw new Error("Payment amount does not match.");
    }

    const receipt =
      data.mpesa_receipt ||
      data.receipt ||
      null;

    const result = await pool.query(
      `UPDATE cyber_payments
       SET status = 'SUCCESS',
           mpesa_receipt = $1,
           updated_at = NOW()
       WHERE id = $2
       RETURNING *`,
      [receipt, payment.id]
    );

    return result.rows[0];
  }

  if (status === "FAILED") {
    const result = await pool.query(
      `UPDATE cyber_payments
       SET status = 'FAILED',
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [payment.id]
    );

    return result.rows[0];
  }

  return payment;
}

// ======================================
// CHECK PAYMENT STATUS
// ======================================

app.get("/api/payments/:id", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM cyber_payments WHERE id = $1`,
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        success: false,
        message: "Payment not found."
      });
    }

    let payment = result.rows[0];

    if (
      payment.status === "PENDING" &&
      payment.payhero_reference
    ) {
      try {
        payment = await verifyCyberPayment(payment);
      } catch (error) {
        console.error(
          "Payment verification error:",
          error.response?.data || error.message
        );
      }
    }

    return res.json({
      success: true,
      payment: {
        id: payment.id,
        amount: payment.amount,
        phone: payment.phone,
        status: payment.status,
        mpesa_receipt: payment.mpesa_receipt,
        created_at: payment.created_at
      }
    });

  } catch (error) {
    console.error("Payment status error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to check payment status."
    });
  }
});

// ======================================
// PAYHERO CALLBACK
// ======================================

app.post("/api/payments/payhero-callback", async (req, res) => {
  try {
    const suppliedKey = req.query.key;
    const expectedKey = process.env.CYBER_CALLBACK_SECRET;

    if (!expectedKey || !safeEqual(suppliedKey, expectedKey)) {
      return res.status(401).json({
        success: false,
        message: "Invalid callback authorization."
      });
    }

    const body = req.body || {};

    const externalReference =
      body.external_reference ||
      body.externalReference ||
      body.reference ||
      body.data?.external_reference ||
      body.data?.externalReference;

    if (!externalReference) {
      return res.status(400).json({
        success: false,
        message: "Missing external reference."
      });
    }

    const result = await pool.query(
      `SELECT * FROM cyber_payments
       WHERE external_reference = $1`,
      [String(externalReference)]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        success: false,
        message: "Payment record not found."
      });
    }

    let payment = result.rows[0];

    if (
      payment.status === "PENDING" &&
      payment.payhero_reference
    ) {
      payment = await verifyCyberPayment(payment);
    }

    return res.json({
      success: true,
      status: payment.status
    });

  } catch (error) {
    console.error(
      "PayHero callback error:",
      error.response?.data || error.message
    );

    return res.status(500).json({
      success: false,
      message: "Callback processing failed."
    });
  }
});

// ======================================
// 404 HANDLER
// ======================================

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API route not found."
  });
});

// ======================================
// START SERVER
// ======================================

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(
        `DENIO TECHNOLOGIES Cyber backend running on port ${PORT}`
      );
    });
  })
  .catch(error => {
    console.error(
      "Database initialization failed:",
      error.message
    );

    process.exit(1);
  });
