// backend/src/routes/agent.js
const express = require("express");
const path = require("path");
const router = express.Router();
const { protect } = require("../middleware/authMiddleware");

// GET /api/agent/download - protejat, doar utilizatori autentificati
router.get("/download", protect, (req, res) => {
  const filePath = path.join(__dirname, "../assets/agent/scanner-agent.js");

  res.download(filePath, "scanner-agent.js", (err) => {
    if (err) {
      console.error("[Agent Download] Error:", err.message);
      if (!res.headersSent) {
        res.status(500).json({ error: "Could not download agent script" });
      }
    }
  });
});

module.exports = router;