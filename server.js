require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const axios = require("axios");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;
const PAYHERO_BASE = "https://backend.payhero.co.ke/api/v2";
const IS_PROD = process.env.NODE_ENV === "production";

const FRONTEND_ORIGIN =
  process.env.FRONTEND_ORIGIN ||
  process.env.CYBER_CORS_ORIGIN ||
  "https://denishtml2025.github.io";

app.use(helmet());
app.use(cors({ origin: FRONTEND_ORIGIN }));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// ======================================
// DATABASE CONFIGURATION
// ======================================

const DATABASE_URL =
  process.env.DATABASE_URL ||
  process.env.CYBER_DATABASE_URL;

const DATABASE_SSL =
  process.env.DATABASE_SSL ||
  process.env.CYBER_DATABASE_SSL;

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_SSL === "true"
    ? { rejectUnauthorized: false }
    : false
});

pool.on("error", error => {
  console.error("Database error:", error.message);
});

// ======================================
// PAYHERO CONFIGURATION (cached)
// ======================================

let _payheroConfig = null;

function getPayHeroConfig() {
  if (_payheroConfig) return _payheroConfig;

  const token =
    process.env.CYBER_PAYHERO_AUTH_TOKEN ||
    process.env.CYBER_PAYHERO_BASIC_TOKEN;

  const channelId = Number(
    process.env.CYBER_PAYHERO_CHANNEL_ID
  );

  const baseUrl = process.env.CYBER_BASE_URL;

  const callbackSecret =
    process.env.CYBER_PAYHERO_CALLBACK_SECRET ||
    process.env.CYBER_CALLBACK_SECRET;

  const missing = [];

  if (!token) {
    missing.push(
      "CYBER_PAYHERO_AUTH_TOKEN (or CYBER_PAYHERO_BASIC_TOKEN)"
    );
  }

  if (!Number.isInteger(channelId) || channelId <= 0) {
    missing.push("CYBER_PAYHERO_CHANNEL_ID");
  }

  if (!baseUrl) missing.push("CYBER_BASE_URL");

  if (!callbackSecret) {
    missing.push(
      "CYBER_PAYHERO_CALLBACK_SECRET (or CYBER_CALLBACK_SECRET)"
    );
  }

  if (missing.length) {
    throw new Error(
      "Missing payment configuration: " + missing.join(", ")
    );
  }

  let parsedUrl;

  try {
    parsedUrl = new URL(baseUrl);
  } catch {
    throw new Error("CYBER_BASE_URL is invalid.");
  }

  if (parsedUrl.protocol !== "https:") {
    throw new Error("CYBER_BASE_URL must use HTTPS.");
  }

  _payheroConfig = {
    token,
    channelId,
    baseUrl: baseUrl.replace(/\/$/, ""),
    callbackSecret
  };

  return _payheroConfig;
}

function getPayHeroHeaders() {
  const { token } = getPayHeroConfig();

  return {
    Authorization: `Basic ${token}`,
    "Content-Type": "application/json"
  };
}

// ======================================
// SERVICES AND PRICES
// ======================================

const CYBER_SERVICES = [
  {
    key: "online-applications",
    title: "Online Applications",
    description: "Assistance with online applications and forms.",
    price: 100
  },
  {
  key: "insurance-cover",
  title: "Insurance Cover",
  description: "Get your insurance cover in minutes.",
  instructions: "Send your full name, email, school ID photo, and 1 parent's details including their ID number.",
  price: 5
},
  
  {
    key: "cv-writing",
    title: "CV Writing",
    description: "Professional CV preparation and formatting.",
    price: 100
  },
  {
    key: "typing",
    title: "Typing Services",
    description: "Typing and document preparation.",
    price: 70
  },
  {
    key: "pdf-conversion",
    title: "PDF Conversion",
    description: "PDF conversion and formatting.",
    price: 30
  },
  {
    key: "graphic-design",
    title: "Graphic Design",
    description: "Posters, logos and business cards.",
    price: 250
  },
  {
    key: "online-registration",
    title: "Online Registration",
    description: "Assistance with online registration.",
    price: 200
  },
  {
    key: "printing",
    title: "Printing Services",
    description: "Document printing services.",
    price: 5
  },
  {
    key: "photocopying",
    title: "Photocopying",
    description: "Document photocopying services.",
    price: 5
  },
  {
    key: "scanning",
    title: "Scanning Services",
    description: "Document scanning and digital copies.",
    price: 20
  },
  {
    key: "research",
    title: "Research Assistance",
    description: "Research and document preparation assistance.",
    price: 150
  }
];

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

function createToken(customer) {
  return jwt.sign(
    {
      id: customer.id,
      phone: customer.phone
    },
    process.env.CYBER_JWT_SECRET,
    { expiresIn: "7d" }
  );
}

// ======================================
// RATE LIMITERS
// ======================================

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many attempts. Please try again later."
  }
});

const paymentLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many payment requests. Please try again later."
  }
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many admin requests. Please try again later."
  }
});

// ======================================
// AUTHENTICATION
// ======================================

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({
      success: false,
      message: "Please log in first."
    });
  }

  try {
    req.customer = jwt.verify(
      token,
      process.env.CYBER_JWT_SECRET
    );

    next();
  } catch {
    return res.status(401).json({
      success: false,
      message: "Your login has expired. Please log in again."
    });
  }
}

function optionalAuthentication(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (token) {
    try {
      req.customer = jwt.verify(
        token,
        process.env.CYBER_JWT_SECRET
      );
    } catch {
      req.customer = null;
    }
  }

  next();
}

// ======================================
// DOCUMENT UPLOAD
// ======================================

const allowedMimeTypes = [
  "application/pdf",
  "image/jpeg",
  "image/png",
  "image/webp",
  "application/msword",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
];

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024
  },
  fileFilter: (req, file, callback) => {
    if (!allowedMimeTypes.includes(file.mimetype)) {
      return callback(
        new Error("Only PDF, Word, JPG and PNG documents are accepted.")
      );
    }

    callback(null, true);
  }
});

// ======================================
// DATABASE TABLES
// ======================================

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_customers (
      id UUID PRIMARY KEY,
      name TEXT NOT NULL,
      phone TEXT UNIQUE NOT NULL,
      email TEXT,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_orders (
      id UUID PRIMARY KEY,
      customer_id UUID REFERENCES cyber_customers(id),
      customer_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      email TEXT,
      service_key TEXT NOT NULL,
      service_title TEXT NOT NULL,
      instructions TEXT,
      amount NUMERIC(12,2) NOT NULL,
      status TEXT NOT NULL DEFAULT 'AWAITING_PAYMENT',
      file_name TEXT,
      file_type TEXT,
      file_data BYTEA,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_payments (
      id UUID PRIMARY KEY,
      external_reference TEXT UNIQUE NOT NULL,
      order_id UUID REFERENCES cyber_orders(id),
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

  await pool.query(`
    ALTER TABLE cyber_payments
    ADD COLUMN IF NOT EXISTS order_id UUID
    REFERENCES cyber_orders(id)
  `);

  console.log("DENIO cyber database initialized.");
}

// ======================================
// HOME AND HEALTH
// ======================================

app.get("/", (req, res) => {
  res.json({
    success: true,
    business: "DENIO TECHNOLOGIES",
    service: "Online Cyber Café",
    message: "Cyber backend is running."
  });
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      success: true,
      backend: "running",
      database: "connected"
    });
  } catch {
    res.status(500).json({
      success: false,
      database: "disconnected"
    });
  }
});

// ======================================
// CUSTOMER REGISTRATION
// ======================================

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const phone = normalizePhone(req.body.phone);
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!name || name.length < 2) {
      return res.status(400).json({
        success: false,
        message: "Enter your full name."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        success: false,
        message: "Password must contain at least 8 characters."
      });
    }

    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid email address."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const id = crypto.randomUUID();

    const result = await pool.query(
      `INSERT INTO cyber_customers
       (id, name, phone, email, password_hash)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, name, phone, email`,
      [id, name, phone, email || null, passwordHash]
    );

    const customer = result.rows[0];

    return res.status(201).json({
      success: true,
      message: "Registration successful.",
      token: createToken(customer),
      customer
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "This phone number is already registered."
      });
    }

    console.error("Registration error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to register customer."
    });
  }
});

// ======================================
// CUSTOMER LOGIN
// ======================================

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);
    const password = String(req.body.password || "");

    const result = await pool.query(
      `SELECT * FROM cyber_customers WHERE phone = $1`,
      [phone]
    );

    if (!result.rowCount) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password."
      });
    }

    const record = result.rows[0];

    const valid = await bcrypt.compare(
      password,
      record.password_hash
    );

    if (!valid) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password."
      });
    }

    const customer = {
      id: record.id,
      name: record.name,
      phone: record.phone,
      email: record.email
    };

    return res.json({
      success: true,
      message: "Login successful.",
      token: createToken(customer),
      customer
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(400).json({
      success: false,
      message: error.message || "Unable to log in."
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
// CREATE CUSTOMER ORDER
// ======================================

app.post(
  "/api/orders",
  optionalAuthentication,
  upload.single("document"),
  async (req, res) => {
    try {
      const name = String(req.body.name || "").trim();
      const phone = normalizePhone(req.body.phone);
      const email = String(req.body.email || "").trim().toLowerCase();
      const serviceKey = String(req.body.serviceKey || "");
      const instructions = String(req.body.instructions || "").trim();

      if (!name) {
        return res.status(400).json({
          success: false,
          message: "Customer name is required."
        });
      }

      const service = CYBER_SERVICES.find(
        item => item.key === serviceKey
      );

      if (!service) {
        return res.status(400).json({
          success: false,
          message: "Invalid service selected."
        });
      }

      const id = crypto.randomUUID();
      const file = req.file || null;

      const result = await pool.query(
        `INSERT INTO cyber_orders
         (id, customer_id, customer_name, phone, email,
          service_key, service_title, instructions, amount,
          file_name, file_type, file_data)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         RETURNING id, customer_name, phone, email,
                   service_title, amount, status, created_at`,
        [
          id,
          req.customer?.id || null,
          name,
          phone,
          email || null,
          service.key,
          service.title,
          instructions,
          service.price,
          file?.originalname || null,
          file?.mimetype || null,
          file?.buffer || null
        ]
      );

      return res.status(201).json({
        success: true,
        message: "Order created. Proceed to payment.",
        order: result.rows[0]
      });

    } catch (error) {
      console.error("Order creation error:", error.message);

      return res.status(400).json({
        success: false,
        message: error.message || "Unable to create order."
      });
    }
  }
);

// ======================================
// CUSTOMER ORDER HISTORY
// ======================================

app.get("/api/orders/my-orders", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, service_title, amount, status, created_at,
              updated_at
       FROM cyber_orders
       WHERE customer_id = $1
       ORDER BY created_at DESC`,
      [req.customer.id]
    );

    res.json({
      success: true,
      orders: result.rows
    });

  } catch (error) {
    console.error("Order history error:", error.message);

    res.status(500).json({
      success: false,
      message: "Unable to retrieve orders."
    });
  }
});

// ======================================
// TRACK AN ORDER (public — no PII)
// ======================================

app.get("/api/orders/:id", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, service_title, amount, status,
              created_at, updated_at
       FROM cyber_orders
       WHERE id = $1`,
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        success: false,
        message: "Order not found."
      });
    }

    res.json({
      success: true,
      order: result.rows[0]
    });

  } catch {
    res.status(400).json({
      success: false,
      message: "Invalid order ID."
    });
  }
});

// ======================================
// DOWNLOAD CUSTOMER DOCUMENT
// ======================================

app.get(
  "/api/orders/:id/document",
  authenticate,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT file_name, file_type, file_data
         FROM cyber_orders
         WHERE id = $1 AND customer_id = $2`,
        [req.params.id, req.customer.id]
      );

      if (!result.rowCount || !result.rows[0].file_data) {
        return res.status(404).json({
          success: false,
          message: "Document not found."
        });
      }

      const file = result.rows[0];

      const safeName = String(file.file_name).replace(/["\\\r\n]/g, "_");

      res.setHeader("Content-Type", file.file_type);
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${safeName}"`
      );

      res.send(file.file_data);

    } catch {
      res.status(500).json({
        success: false,
        message: "Unable to retrieve document."
      });
    }
  }
);

// ======================================
// START PAYHERO PAYMENT
// ======================================

app.post("/api/payments/start", paymentLimiter, async (req, res) => {
  try {
    const config = getPayHeroConfig();

    const phone = normalizePhone(req.body.phone);
    const orderId = String(req.body.orderId || "");

    if (!orderId) {
      return res.status(400).json({
        success: false,
        message: "An order ID is required."
      });
    }

    const orderResult = await pool.query(
      `SELECT * FROM cyber_orders WHERE id = $1`,
      [orderId]
    );

    if (!orderResult.rowCount) {
      return res.status(404).json({
        success: false,
        message: "Order not found."
      });
    }

    const order = orderResult.rows[0];

    if (order.status !== "AWAITING_PAYMENT") {
      return res.status(400).json({
        success: false,
        message: "This order is not awaiting payment."
      });
    }

    if (phone !== order.phone) {
      return res.status(400).json({
        success: false,
        message: "Payment phone must match the order phone."
      });
    }

    const pending = await pool.query(
      `SELECT id FROM cyber_payments
       WHERE order_id = $1 AND status = 'PENDING'`,
      [order.id]
    );

    if (pending.rowCount) {
      return res.status(409).json({
        success: false,
        message:
          "A payment is already pending for this order. " +
          "Please complete it or wait for it to expire."
      });
    }

    const amount = Number(order.amount);

    if (!Number.isFinite(amount) || amount <= 0) {
      throw new Error("Invalid order payment amount.");
    }

    const paymentId = crypto.randomUUID();
    const externalReference = `DENIO-CYBER-${paymentId}`;

    const callbackUrl =
      `${config.baseUrl}/api/payments/payhero-callback?key=` +
      encodeURIComponent(config.callbackSecret);

    await pool.query(
      `INSERT INTO cyber_payments
       (id, external_reference, order_id, phone,
        customer_name, amount, status)
       VALUES ($1,$2,$3,$4,$5,$6,'PENDING')`,
      [
        paymentId,
        externalReference,
        order.id,
        phone,
        order.customer_name,
        amount
      ]
    );

    const response = await axios.post(
      `${PAYHERO_BASE}/payments`,
      {
        amount,
        phone_number: phone,
        channel_id: config.channelId,
        provider: "m-pesa",
        external_reference: externalReference,
        customer_name: order.customer_name,
        callback_url: callbackUrl
      },
      {
        headers: getPayHeroHeaders(),
        timeout: 30000
      }
    );

    const reference = response.data?.reference;

    if (!reference) {
      console.error("PayHero response:", response.data);

      await pool.query(
        `UPDATE cyber_payments
         SET status = 'FAILED', updated_at = NOW()
         WHERE id = $1`,
        [paymentId]
      );

      throw new Error("PayHero did not return a payment reference.");
    }

    await pool.query(
      `UPDATE cyber_payments
       SET payhero_reference = $1, updated_at = NOW()
       WHERE id = $2`,
      [String(reference), paymentId]
    );

    res.json({
      success: true,
      paymentId,
      orderId: order.id,
      status: "PENDING",
      message: "M-Pesa payment request sent."
    });

  } catch (error) {
    console.error(
      "Payment initiation error:",
      error.response?.data || error.message
    );

    res.status(500).json({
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
  const status = String(data.status || "").toUpperCase();

  const providerRef =
    data.external_reference || data.externalReference || null;

  if (providerRef && String(providerRef) !== payment.external_reference) {
    throw new Error("Payment external reference mismatch.");
  }

  if (["SUCCESS", "COMPLETED", "PAID"].includes(status)) {
    const paidPhone = normalizePhone(
      data.phone_number || data.phone || payment.phone
    );

    const paidAmount = Number(data.amount);

    if (paidPhone !== payment.phone) {
      throw new Error("Payment phone does not match.");
    }

    if (
      !Number.isFinite(paidAmount) ||
      Math.round(paidAmount * 100) !==
        Math.round(Number(payment.amount) * 100)
    ) {
      throw new Error("Payment amount is missing or does not match.");
    }

    const receipt =
      data.mpesa_receipt ||
      data.receipt ||
      null;

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const updatedPayment = await client.query(
        `UPDATE cyber_payments
         SET status = 'SUCCESS',
             mpesa_receipt = $1,
             updated_at = NOW()
         WHERE id = $2 AND status = 'PENDING'
         RETURNING *`,
        [receipt, payment.id]
      );

      if (updatedPayment.rowCount) {
        await client.query(
          `UPDATE cyber_orders
           SET status = 'PAID', updated_at = NOW()
           WHERE id = $1 AND status = 'AWAITING_PAYMENT'`,
          [payment.order_id]
        );
      }

      await client.query("COMMIT");

      return updatedPayment.rows[0] || payment;

    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  if (["FAILED", "CANCELLED", "CANCELED", "DECLINED"].includes(status)) {
    const result = await pool.query(
      `UPDATE cyber_payments
       SET status = 'FAILED', updated_at = NOW()
       WHERE id = $1 AND status = 'PENDING'
       RETURNING *`,
      [payment.id]
    );

    return result.rows[0] || payment;
  }

  return payment;
}

// ======================================
// CHECK PAYMENT
// ======================================

app.get("/api/payments/:id", paymentLimiter, async (req, res) => {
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
          "Verification error:",
          error.response?.data || error.message
        );
      }
    }

    res.json({
      success: true,
      payment: {
        id: payment.id,
        orderId: payment.order_id,
        amount: payment.amount,
        phone: String(payment.phone).replace(/(\d{4})\d{3}(\d{3})/, "$1***$2"),
        status: payment.status,
        mpesa_receipt: payment.mpesa_receipt
      }
    });

  } catch {
    res.status(500).json({
      success: false,
      message: "Unable to check payment."
    });
  }
});

// ======================================
// PAYHERO CALLBACK
// ======================================

app.post("/api/payments/payhero-callback", async (req, res) => {
  try {
    const config = getPayHeroConfig();

    if (!safeEqual(req.query.key, config.callbackSecret)) {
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

    res.json({
      success: true,
      status: payment.status
    });

  } catch (error) {
    console.error(
      "Callback error:",
      error.response?.data || error.message
    );

    res.status(500).json({
      success: false,
      message: "Callback processing failed."
    });
  }
});

// ======================================
// ADMIN ORDER STATUS UPDATE
// ======================================

app.patch(
  "/api/admin/orders/:id/status",
  adminLimiter,
  async (req, res) => {
    try {
      const suppliedKey = req.headers["x-admin-key"];
      const expectedKey = process.env.CYBER_ADMIN_SECRET;

      if (!expectedKey || !safeEqual(suppliedKey, expectedKey)) {
        console.warn(
          `Admin auth failed from ${req.ip} for order ${req.params.id}`
        );

        return res.status(401).json({
          success: false,
          message: "Unauthorized."
        });
      }

      const allowedStatuses = [
        "PROCESSING",
        "IN_PROGRESS",
        "COMPLETED",
        "CANCELLED"
      ];

      const status = String(req.body.status || "").toUpperCase();

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid order status."
        });
      }

      const result = await pool.query(
        `UPDATE cyber_orders
         SET status = $1, updated_at = NOW()
         WHERE id = $2
           AND status <> 'AWAITING_PAYMENT'
           AND NOT ($1 = 'CANCELLED' AND status = 'PAID')
         RETURNING id, status`,
        [status, req.params.id]
      );

      if (!result.rowCount) {
        return res.status(404).json({
          success: false,
          message: "Paid order not found, or cancellation not allowed."
        });
      }

      console.log(
        `Admin updated order ${req.params.id} to ${status} from ${req.ip}`
      );

      res.json({
        success: true,
        order: result.rows[0]
      });

    } catch (error) {
      console.error("Admin update error:", error.message);

      res.status(500).json({
        success: false,
        message: "Unable to update order."
      });
    }
  }
);

// ======================================
// ERROR HANDLER
// ======================================

app.use((error, req, res, next) => {
  console.error("Request error:", error.message);

  res.status(400).json({
    success: false,
    message: IS_PROD
      ? "Request failed."
      : (error.message || "Request failed.")
  });
});

// ======================================
// 404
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

if (
  !process.env.CYBER_JWT_SECRET ||
  process.env.CYBER_JWT_SECRET.length < 32
) {
  console.error(
    "CYBER_JWT_SECRET must be set and at least 32 characters long."
  );
  process.exit(1);
}

try {
  getPayHeroConfig();
} catch (error) {
  console.error("PayHero configuration error:", error.message);
  process.exit(1);
}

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

const multer = require("multer");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;
const PAYHERO_BASE = "https://backend.payhero.co.ke/api/v2";
const IS_PROD = process.env.NODE_ENV === "production";

const FRONTEND_ORIGIN =
  process.env.FRONTEND_ORIGIN ||
  process.env.CYBER_CORS_ORIGIN ||
  "https://denishtml2025.github.io";

app.use(helmet());
app.use(cors({ origin: FRONTEND_ORIGIN }));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// ======================================
// DATABASE CONFIGURATION
// ======================================

const DATABASE_URL =
  process.env.DATABASE_URL ||
  process.env.CYBER_DATABASE_URL;

const DATABASE_SSL =
  process.env.DATABASE_SSL ||
  process.env.CYBER_DATABASE_SSL;

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_SSL === "true"
    ? { rejectUnauthorized: false }
    : false
});

pool.on("error", error => {
  console.error("Database error:", error.message);
});

// ======================================
// PAYHERO CONFIGURATION (cached)
// ======================================

let _payheroConfig = null;

function getPayHeroConfig() {
  if (_payheroConfig) return _payheroConfig;

  const token =
    process.env.CYBER_PAYHERO_AUTH_TOKEN ||
    process.env.CYBER_PAYHERO_BASIC_TOKEN;

  const channelId = Number(
    process.env.CYBER_PAYHERO_CHANNEL_ID
  );

  const baseUrl = process.env.CYBER_BASE_URL;

  const callbackSecret =
    process.env.CYBER_PAYHERO_CALLBACK_SECRET ||
    process.env.CYBER_CALLBACK_SECRET;

  const missing = [];

  if (!token) {
    missing.push(
      "CYBER_PAYHERO_AUTH_TOKEN (or CYBER_PAYHERO_BASIC_TOKEN)"
    );
  }

  if (!Number.isInteger(channelId) || channelId <= 0) {
    missing.push("CYBER_PAYHERO_CHANNEL_ID");
  }

  if (!baseUrl) missing.push("CYBER_BASE_URL");

  if (!callbackSecret) {
    missing.push(
      "CYBER_PAYHERO_CALLBACK_SECRET (or CYBER_CALLBACK_SECRET)"
    );
  }

  if (missing.length) {
    throw new Error(
      "Missing payment configuration: " + missing.join(", ")
    );
  }

  let parsedUrl;

  try {
    parsedUrl = new URL(baseUrl);
  } catch {
    throw new Error("CYBER_BASE_URL is invalid.");
  }

  if (parsedUrl.protocol !== "https:") {
    throw new Error("CYBER_BASE_URL must use HTTPS.");
  }

  _payheroConfig = {
    token,
    channelId,
    baseUrl: baseUrl.replace(/\/$/, ""),
    callbackSecret
  };

  return _payheroConfig;
}

function getPayHeroHeaders() {
  const { token } = getPayHeroConfig();

  return {
    Authorization: `Basic ${token}`,
    "Content-Type": "application/json"
  };
}

// ======================================
// SERVICES AND PRICES
// ======================================

const CYBER_SERVICES = [
  {
    key: "online-applications",
    title: "Online Applications",
    description: "Assistance with online applications and forms.",
    price: 100
  }, 
  {
    key: "insurance-cover",
    title: "Insurance Cover",
    description: " get your insurance cover in minutes.", 
    "instructions": "Send your  full name,email,school id photo 1 parent details including id number.",
     price: 1
  },
  
  {
    key: "cv-writing",
    title: "CV Writing",
    description: "Professional CV preparation and formatting.",
    price: 100
  },
  {
    key: "typing",
    title: "Typing Services",
    description: "Typing and document preparation.",
    price: 70
  },
  {
    key: "pdf-conversion",
    title: "PDF Conversion",
    description: "PDF conversion and formatting.",
    price: 30
  },
  {
    key: "graphic-design",
    title: "Graphic Design",
    description: "Posters, logos and business cards.",
    price: 250
  },
  {
    key: "online-registration",
    title: "Online Registration",
    description: "Assistance with online registration.",
    price: 200
  },
  {
    key: "printing",
    title: "Printing Services",
    description: "Document printing services.",
    price: 5
  },
  {
    key: "photocopying",
    title: "Photocopying",
    description: "Document photocopying services.",
    price: 5
  },
  {
    key: "scanning",
    title: "Scanning Services",
    description: "Document scanning and digital copies.",
    price: 20
  },
  {
    key: "research",
    title: "Research Assistance",
    description: "Research and document preparation assistance.",
    price: 150
  }
];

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

function createToken(customer) {
  return jwt.sign(
    {
      id: customer.id,
      phone: customer.phone
    },
    process.env.CYBER_JWT_SECRET,
    { expiresIn: "7d" }
  );
}

// ======================================
// RATE LIMITERS
// ======================================

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many attempts. Please try again later."
  }
});

const paymentLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many payment requests. Please try again later."
  }
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many admin requests. Please try again later."
  }
});

// ======================================
// AUTHENTICATION
// ======================================

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({
      success: false,
      message: "Please log in first."
    });
  }

  try {
    req.customer = jwt.verify(
      token,
      process.env.CYBER_JWT_SECRET
    );

    next();
  } catch {
    return res.status(401).json({
      success: false,
      message: "Your login has expired. Please log in again."
    });
  }
}

function optionalAuthentication(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (token) {
    try {
      req.customer = jwt.verify(
        token,
        process.env.CYBER_JWT_SECRET
      );
    } catch {
      req.customer = null;
    }
  }

  next();
}

// ======================================
// DOCUMENT UPLOAD
// ======================================

const allowedMimeTypes = [
  "application/pdf",
  "image/jpeg",
  "image/png",
  "image/webp",
  "application/msword",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
];

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024
  },
  fileFilter: (req, file, callback) => {
    if (!allowedMimeTypes.includes(file.mimetype)) {
      return callback(
        new Error("Only PDF, Word, JPG and PNG documents are accepted.")
      );
    }

    callback(null, true);
  }
});

// ======================================
// DATABASE TABLES
// ======================================

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_customers (
      id UUID PRIMARY KEY,
      name TEXT NOT NULL,
      phone TEXT UNIQUE NOT NULL,
      email TEXT,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_orders (
      id UUID PRIMARY KEY,
      customer_id UUID REFERENCES cyber_customers(id),
      customer_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      email TEXT,
      service_key TEXT NOT NULL,
      service_title TEXT NOT NULL,
      instructions TEXT,
      amount NUMERIC(12,2) NOT NULL,
      status TEXT NOT NULL DEFAULT 'AWAITING_PAYMENT',
      file_name TEXT,
      file_type TEXT,
      file_data BYTEA,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_payments (
      id UUID PRIMARY KEY,
      external_reference TEXT UNIQUE NOT NULL,
      order_id UUID REFERENCES cyber_orders(id),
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

  await pool.query(`
    ALTER TABLE cyber_payments
    ADD COLUMN IF NOT EXISTS order_id UUID
    REFERENCES cyber_orders(id)
  `);

  console.log("DENIO cyber database initialized.");
}

// ======================================
// HOME AND HEALTH
// ======================================

app.get("/", (req, res) => {
  res.json({
    success: true,
    business: "DENIO TECHNOLOGIES",
    service: "Online Cyber Café",
    message: "Cyber backend is running."
  });
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      success: true,
      backend: "running",
      database: "connected"
    });
  } catch {
    res.status(500).json({
      success: false,
      database: "disconnected"
    });
  }
});

// ======================================
// CUSTOMER REGISTRATION
// ======================================

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const phone = normalizePhone(req.body.phone);
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!name || name.length < 2) {
      return res.status(400).json({
        success: false,
        message: "Enter your full name."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        success: false,
        message: "Password must contain at least 8 characters."
      });
    }

    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid email address."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const id = crypto.randomUUID();

    const result = await pool.query(
      `INSERT INTO cyber_customers
       (id, name, phone, email, password_hash)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, name, phone, email`,
      [id, name, phone, email || null, passwordHash]
    );

    const customer = result.rows[0];

    return res.status(201).json({
      success: true,
      message: "Registration successful.",
      token: createToken(customer),
      customer
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "This phone number is already registered."
      });
    }

    console.error("Registration error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to register customer."
    });
  }
});

// ======================================
// CUSTOMER LOGIN
// ======================================

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);
    const password = String(req.body.password || "");

    const result = await pool.query(
      `SELECT * FROM cyber_customers WHERE phone = $1`,
      [phone]
    );

    if (!result.rowCount) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password."
      });
    }

    const record = result.rows[0];

    const valid = await bcrypt.compare(
      password,
      record.password_hash
    );

    if (!valid) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password."
      });
    }

    const customer = {
      id: record.id,
      name: record.name,
      phone: record.phone,
      email: record.email
    };

    return res.json({
      success: true,
      message: "Login successful.",
      token: createToken(customer),
      customer
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(400).json({
      success: false,
      message: error.message || "Unable to log in."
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
// CREATE CUSTOMER ORDER
// ======================================

app.post(
  "/api/orders",
  optionalAuthentication,
  upload.single("document"),
  async (req, res) => {
    try {
      const name = String(req.body.name || "").trim();
      const phone = normalizePhone(req.body.phone);
      const email = String(req.body.email || "").trim().toLowerCase();
      const serviceKey = String(req.body.serviceKey || "");
      const instructions = String(req.body.instructions || "").trim();

      if (!name) {
        return res.status(400).json({
          success: false,
          message: "Customer name is required."
        });
      }

      const service = CYBER_SERVICES.find(
        item => item.key === serviceKey
      );

      if (!service) {
        return res.status(400).json({
          success: false,
          message: "Invalid service selected."
        });
      }

      const id = crypto.randomUUID();
      const file = req.file || null;

      const result = await pool.query(
        `INSERT INTO cyber_orders
         (id, customer_id, customer_name, phone, email,
          service_key, service_title, instructions, amount,
          file_name, file_type, file_data)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         RETURNING id, customer_name, phone, email,
                   service_title, amount, status, created_at`,
        [
          id,
          req.customer?.id || null,
          name,
          phone,
          email || null,
          service.key,
          service.title,
          instructions,
          service.price,
          file?.originalname || null,
          file?.mimetype || null,
          file?.buffer || null
        ]
      );

      return res.status(201).json({
        success: true,
        message: "Order created. Proceed to payment.",
        order: result.rows[0]
      });

    } catch (error) {
      console.error("Order creation error:", error.message);

      return res.status(400).json({
        success: false,
        message: error.message || "Unable to create order."
      });
    }
  }
);

// ======================================
// CUSTOMER ORDER HISTORY
// ======================================

app.get("/api/orders/my-orders", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, service_title, amount, status, created_at,
              updated_at
       FROM cyber_orders
       WHERE customer_id = $1
       ORDER BY created_at DESC`,
      [req.customer.id]
    );

    res.json({
      success: true,
      orders: result.rows
    });

  } catch (error) {
    console.error("Order history error:", error.message);

    res.status(500).json({
      success: false,
      message: "Unable to retrieve orders."
    });
  }
});

// ======================================
// TRACK AN ORDER (public — no PII)
// ======================================

app.get("/api/orders/:id", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, service_title, amount, status,
              created_at, updated_at
       FROM cyber_orders
       WHERE id = $1`,
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        success: false,
        message: "Order not found."
      });
    }

    res.json({
      success: true,
      order: result.rows[0]
    });

  } catch {
    res.status(400).json({
      success: false,
      message: "Invalid order ID."
    });
  }
});

// ======================================
// DOWNLOAD CUSTOMER DOCUMENT
// ======================================

app.get(
  "/api/orders/:id/document",
  authenticate,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT file_name, file_type, file_data
         FROM cyber_orders
         WHERE id = $1 AND customer_id = $2`,
        [req.params.id, req.customer.id]
      );

      if (!result.rowCount || !result.rows[0].file_data) {
        return res.status(404).json({
          success: false,
          message: "Document not found."
        });
      }

      const file = result.rows[0];

      const safeName = String(file.file_name).replace(/["\\\r\n]/g, "_");

      res.setHeader("Content-Type", file.file_type);
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${safeName}"`
      );

      res.send(file.file_data);

    } catch {
      res.status(500).json({
        success: false,
        message: "Unable to retrieve document."
      });
    }
  }
);

// ======================================
// START PAYHERO PAYMENT
// ======================================

app.post("/api/payments/start", paymentLimiter, async (req, res) => {
  try {
    const config = getPayHeroConfig();

    const phone = normalizePhone(req.body.phone);
    const orderId = String(req.body.orderId || "");

    if (!orderId) {
      return res.status(400).json({
        success: false,
        message: "An order ID is required."
      });
    }

    const orderResult = await pool.query(
      `SELECT * FROM cyber_orders WHERE id = $1`,
      [orderId]
    );

    if (!orderResult.rowCount) {
      return res.status(404).json({
        success: false,
        message: "Order not found."
      });
    }

    const order = orderResult.rows[0];

    if (order.status !== "AWAITING_PAYMENT") {
      return res.status(400).json({
        success: false,
        message: "This order is not awaiting payment."
      });
    }

    if (phone !== order.phone) {
      return res.status(400).json({
        success: false,
        message: "Payment phone must match the order phone."
      });
    }

    const pending = await pool.query(
      `SELECT id FROM cyber_payments
       WHERE order_id = $1 AND status = 'PENDING'`,
      [order.id]
    );

    if (pending.rowCount) {
      return res.status(409).json({
        success: false,
        message:
          "A payment is already pending for this order. " +
          "Please complete it or wait for it to expire."
      });
    }

    const amount = Number(order.amount);

    if (!Number.isFinite(amount) || amount <= 0) {
      throw new Error("Invalid order payment amount.");
    }

    const paymentId = crypto.randomUUID();
    const externalReference = `DENIO-CYBER-${paymentId}`;

    const callbackUrl =
      `${config.baseUrl}/api/payments/payhero-callback?key=` +
      encodeURIComponent(config.callbackSecret);

    await pool.query(
      `INSERT INTO cyber_payments
       (id, external_reference, order_id, phone,
        customer_name, amount, status)
       VALUES ($1,$2,$3,$4,$5,$6,'PENDING')`,
      [
        paymentId,
        externalReference,
        order.id,
        phone,
        order.customer_name,
        amount
      ]
    );

    const response = await axios.post(
      `${PAYHERO_BASE}/payments`,
      {
        amount,
        phone_number: phone,
        channel_id: config.channelId,
        provider: "m-pesa",
        external_reference: externalReference,
        customer_name: order.customer_name,
        callback_url: callbackUrl
      },
      {
        headers: getPayHeroHeaders(),
        timeout: 30000
      }
    );

    const reference = response.data?.reference;

    if (!reference) {
      console.error("PayHero response:", response.data);

      await pool.query(
        `UPDATE cyber_payments
         SET status = 'FAILED', updated_at = NOW()
         WHERE id = $1`,
        [paymentId]
      );

      throw new Error("PayHero did not return a payment reference.");
    }

    await pool.query(
      `UPDATE cyber_payments
       SET payhero_reference = $1, updated_at = NOW()
       WHERE id = $2`,
      [String(reference), paymentId]
    );

    res.json({
      success: true,
      paymentId,
      orderId: order.id,
      status: "PENDING",
      message: "M-Pesa payment request sent."
    });

  } catch (error) {
    console.error(
      "Payment initiation error:",
      error.response?.data || error.message
    );

    res.status(500).json({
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
  const status = String(data.status || "").toUpperCase();

  const providerRef =
    data.external_reference || data.externalReference || null;

  if (providerRef && String(providerRef) !== payment.external_reference) {
    throw new Error("Payment external reference mismatch.");
  }

  if (["SUCCESS", "COMPLETED", "PAID"].includes(status)) {
    const paidPhone = normalizePhone(
      data.phone_number || data.phone || payment.phone
    );

    const paidAmount = Number(data.amount);

    if (paidPhone !== payment.phone) {
      throw new Error("Payment phone does not match.");
    }

    if (
      !Number.isFinite(paidAmount) ||
      Math.round(paidAmount * 100) !==
        Math.round(Number(payment.amount) * 100)
    ) {
      throw new Error("Payment amount is missing or does not match.");
    }

    const receipt =
      data.mpesa_receipt ||
      data.receipt ||
      null;

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const updatedPayment = await client.query(
        `UPDATE cyber_payments
         SET status = 'SUCCESS',
             mpesa_receipt = $1,
             updated_at = NOW()
         WHERE id = $2 AND status = 'PENDING'
         RETURNING *`,
        [receipt, payment.id]
      );

      if (updatedPayment.rowCount) {
        await client.query(
          `UPDATE cyber_orders
           SET status = 'PAID', updated_at = NOW()
           WHERE id = $1 AND status = 'AWAITING_PAYMENT'`,
          [payment.order_id]
        );
      }

      await client.query("COMMIT");

      return updatedPayment.rows[0] || payment;

    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  if (["FAILED", "CANCELLED", "CANCELED", "DECLINED"].includes(status)) {
    const result = await pool.query(
      `UPDATE cyber_payments
       SET status = 'FAILED', updated_at = NOW()
       WHERE id = $1 AND status = 'PENDING'
       RETURNING *`,
      [payment.id]
    );

    return result.rows[0] || payment;
  }

  return payment;
}

// ======================================
// CHECK PAYMENT
// ======================================

app.get("/api/payments/:id", paymentLimiter, async (req, res) => {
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
          "Verification error:",
          error.response?.data || error.message
        );
      }
    }

    res.json({
      success: true,
      payment: {
        id: payment.id,
        orderId: payment.order_id,
        amount: payment.amount,
        phone: String(payment.phone).replace(/(\d{4})\d{3}(\d{3})/, "$1***$2"),
        status: payment.status,
        mpesa_receipt: payment.mpesa_receipt
      }
    });

  } catch {
    res.status(500).json({
      success: false,
      message: "Unable to check payment."
    });
  }
});

// ======================================
// PAYHERO CALLBACK
// ======================================

app.post("/api/payments/payhero-callback", async (req, res) => {
  try {
    const config = getPayHeroConfig();

    if (!safeEqual(req.query.key, config.callbackSecret)) {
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

    res.json({
      success: true,
      status: payment.status
    });

  } catch (error) {
    console.error(
      "Callback error:",
      error.response?.data || error.message
    );

    res.status(500).json({
      success: false,
      message: "Callback processing failed."
    });
  }
});

// ======================================
// ADMIN ORDER STATUS UPDATE
// ======================================

app.patch(
  "/api/admin/orders/:id/status",
  adminLimiter,
  async (req, res) => {
    try {
      const suppliedKey = req.headers["x-admin-key"];
      const expectedKey = process.env.CYBER_ADMIN_SECRET;

      if (!expectedKey || !safeEqual(suppliedKey, expectedKey)) {
        console.warn(
          `Admin auth failed from ${req.ip} for order ${req.params.id}`
        );

        return res.status(401).json({
          success: false,
          message: "Unauthorized."
        });
      }

      const allowedStatuses = [
        "PROCESSING",
        "IN_PROGRESS",
        "COMPLETED",
        "CANCELLED"
      ];

      const status = String(req.body.status || "").toUpperCase();

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid order status."
        });
      }

      const result = await pool.query(
        `UPDATE cyber_orders
         SET status = $1, updated_at = NOW()
         WHERE id = $2
           AND status <> 'AWAITING_PAYMENT'
           AND NOT ($1 = 'CANCELLED' AND status = 'PAID')
         RETURNING id, status`,
        [status, req.params.id]
      );

      if (!result.rowCount) {
        return res.status(404).json({
          success: false,
          message: "Paid order not found, or cancellation not allowed."
        });
      }

      console.log(
        `Admin updated order ${req.params.id} to ${status} from ${req.ip}`
      );

      res.json({
        success: true,
        order: result.rows[0]
      });

    } catch (error) {
      console.error("Admin update error:", error.message);

      res.status(500).json({
        success: false,
        message: "Unable to update order."
      });
    }
  }
);

// ======================================
// ERROR HANDLER
// ======================================

app.use((error, req, res, next) => {
  console.error("Request error:", error.message);

  res.status(400).json({
    success: false,
    message: IS_PROD
      ? "Request failed."
      : (error.message || "Request failed.")
  });
});

// ======================================
// 404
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

if (
  !process.env.CYBER_JWT_SECRET ||
  process.env.CYBER_JWT_SECRET.length < 32
) {
  console.error(
    "CYBER_JWT_SECRET must be set and at least 32 characters long."
  );
  process.exit(1);
}

try {
  getPayHeroConfig();
} catch (error) {
  console.error("PayHero configuration error:", error.message);
  process.exit(1);
}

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
