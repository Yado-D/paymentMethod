import express from "express";
import mongoose from "mongoose";
import dotenv from "dotenv";
import bodyParser from "body-parser";
import crypto from "crypto";

dotenv.config();

const app = express();
app.use(bodyParser.json());

// --------------------
// MongoDB Connection
// --------------------
mongoose
  .connect(process.env.MONGO_URI, {
    useNewUrlParser: true,
    useUnifiedTopology: true,
  })
  .then(() => console.log("✅ MongoDB connected"))
  .catch((err) => console.error("❌ MongoDB connection error:", err));

// --------------------
// Schema & Model
// --------------------
const transactionSchema = new mongoose.Schema(
  {
    txn_id: { type: String, unique: true, required: true }, // Reference ID
    provider: {
      type: String,
      enum: ["CBE", "Telebirr", "BOA"],
      required: true,
    },
    amount: { type: Number, required: true },
    used: {
      type: Boolean,
      default: false,
    },
    used_by: { type: String }, // user id or bot id
    used_at: { type: Date },
    timestamp: { type: Date, required: true },
    device_id: { type: String, required: true },
  },
  { timestamps: true }
);

const Transaction = mongoose.model("Transaction", transactionSchema);

// --------------------
// Middleware: Verify HMAC Signature
// --------------------
function verifySignature(req, res, next) {
  try {
    const clientSignature = req.headers["x-signature"];
    const secret = process.env.SYNC_SECRET;

    if (!clientSignature || !secret) {
      return res.status(403).json({ error: "Missing signature" });
    }

    const payload = JSON.stringify(req.body);
    const serverSignature = crypto
      .createHmac("sha256", secret)
      .update(payload)
      .digest("hex");

    if (clientSignature !== serverSignature) {
      return res.status(403).json({ error: "Invalid signature" });
    }

    next();
  } catch (err) {
    return res.status(500).json({ error: "Signature verification failed" });
  }
}

// --------------------
// Endpoint: Sync Transactions
// --------------------
app.post("/api/transactions/sync", verifySignature, async (req, res) => {
  const { device_id, transactions } = req.body;

  if (!device_id || !transactions || !Array.isArray(transactions)) {
    return res.status(400).json({ error: "Invalid payload" });
  }

  const synced = [];
  const duplicates = [];

  for (const txn of transactions) {
    try {
      const newTxn = new Transaction({ ...txn, device_id });
      await newTxn.save();
      synced.push(txn.txn_id);
    } catch (err) {
      if (err.code === 11000) {
        duplicates.push(txn.txn_id); // duplicate txn_id
      } else {
        console.error("Save error:", err.message);
      }
    }
  }

  res.json({
    status: duplicates.length ? "partial" : "success",
    synced,
    duplicates,
  });
});

// --------------------
// Server Start
// --------------------
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
