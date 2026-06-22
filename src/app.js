const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const morgan = require("morgan");
const helmet = require("helmet"); // Recomandat pentru securitate
const authRouter = require("./routes/auth"); // <--- IMPORT NOU
const agentRouter = require("./routes/agent");
require("dotenv").config();

const reportsRouter = require("./routes/reports");

// --- VALIDARE CONFIGURATIE (FAIL FAST) ---
if (!process.env.MONGO_URI) {
  console.error("FATAL ERROR: MONGO_URI environment variable is not defined.");
  process.exit(1);
}

const app = express();
const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI;

// --- MIDDLEWARE ---

// Security Headers
app.use(helmet());

// CORS - Restrictiv in productie
app.use(
  cors({
    origin: process.env.FRONTEND_URL,
    credentials: true,
    methods: ["GET", "POST", "DELETE", "OPTIONS"],
  })
);

// Body Parsing
app.use(express.json({ limit: "10mb" })); // Limita explicita pentru payload JSON
app.use(express.urlencoded({ extended: true }));

// Logging - 'tiny' sau 'combined' in productie, 'dev' local
app.use(morgan(process.env.NODE_ENV === "production" ? "combined" : "dev"));

// --- RUTE ---

// Health check endpoint
app.get("/health", (req, res) => {
  res.status(200).json({
    status: "ok",
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  });
});

app.use("/api/auth", authRouter); // <--- RUTA NOUA
app.use("/api/reports", reportsRouter);
app.use("/api/agent", agentRouter);

// Root endpoint info
app.get("/", (req, res) => {
  res.json({
    message: "SecuPipelineJS API",
    version: "1.0.0",
    environment: process.env.NODE_ENV,
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: "Route not found" });
});

// --- ERROR HANDLING CENTRALIZAT ---
app.use((err, req, res, next) => {
  console.error(`[Error] ${err.message}`);

  // În producție, ascundem stack trace-ul pentru securitate
  const response = {
    error: {
      message: err.message || "Internal server error",
      status: err.status || 500,
    },
  };

  if (process.env.NODE_ENV !== "production") {
    response.error.stack = err.stack;
  }

  res.status(err.status || 500).json(response);
});

// --- DATABASE & SERVER START ---

mongoose
  .connect(MONGO_URI, {
    // Opțiunile useNewUrlParser și useUnifiedTopology nu mai sunt necesare în Mongoose 6+,
    // dar le putem păstra pentru compatibilitate inversă dacă e cazul.
  })
  .then(() => {
    console.log("✓ Connected to MongoDB");
    // Pornim serverul doar DUPĂ ce avem conexiunea la bază
    app.listen(PORT, () => {
      console.log(`\n🚀 SecuPipelineJS Backend running`);
      console.log(`   - Port: ${PORT}`);
      console.log(`   - Environment: ${process.env.NODE_ENV}`);
      console.log(`   - DB Protected: Yes`);
    });
  })
  .catch((err) => {
    console.error("✗ MongoDB connection error:", err.message);
    process.exit(1);
  });

// Graceful shutdown
const shutdown = () => {
  console.log("\nSIGTERM/SIGINT received, closing server...");
  mongoose.connection.close(false, () => {
    console.log("MongoDB connection closed");
    process.exit(0);
  });
};

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

module.exports = app;
