const jwt = require("jsonwebtoken");
const User = require("../models/User");

const protect = async (req, res, next) => {
  let token;

  // 1. Verificare API Key (Pentru Scripturi/CI-CD)
  if (req.headers["x-api-key"]) {
    try {
      const apiKey = req.headers["x-api-key"];
      const user = await User.findOne({ apiKey }).select("-password");

      if (!user) {
        // Folosim return res.json in loc de throw new Error
        return res.status(401).json({ message: "Invalid API Key" });
      }

      req.user = user;
      return next();
    } catch (error) {
      console.error("API Key error:", error.message);
      return res.status(401).json({ message: "API Key authentication failed" });
    }
  }

  // 2. Verificare Bearer Token (Pentru Browser - Login Clasic)
  if (
    req.headers.authorization &&
    req.headers.authorization.startsWith("Bearer")
  ) {
    try {
      token = req.headers.authorization.split(" ")[1];
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      req.user = await User.findById(decoded.id).select("-password");

      if (!req.user) {
        return res
          .status(401)
          .json({ message: "Not authorized, user not found" });
      }

      return next();
    } catch (error) {
      // AICI ERA PROBLEMA MAJORITATII CRASH-URILOR
      console.error("JWT Error:", error.message);
      return res
        .status(401)
        .json({ message: "Not authorized, token failed or expired" });
    }
  }

  if (!token) {
    return res
      .status(401)
      .json({ message: "Not authorized, no token or api key" });
  }
};

const admin = (req, res, next) => {
  if (req.user && req.user.role === "admin") {
    next();
  } else {
    // La fel si aici, returnam un raspuns clar
    return res.status(401).json({ message: "Not authorized as an admin" });
  }
};

module.exports = { protect, admin };
