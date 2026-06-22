const mongoose = require("mongoose");
const User = require("../src/models/User");
require("dotenv").config();

async function createScannerUser() {
  try {
    await mongoose.connect(process.env.MONGO_URI);
    console.log("✓ Connected to MongoDB");

    // Creeaza user pentru scanner
    const scannerUser = await User.create({
      name: "Scanner Agent",
      email: "andrei@example.com",
      password: "password123",
      apiKey: "secu_b78a345e37957b9be12afa7f942d3ac7a17fd17b7362eac4c793de84187f2499", // Aceasta e cheia pe care o vei folosi
      role: "admin",
    });

    console.log("✅ Scanner user created!");
    console.log(`📝 API Key: ${scannerUser.apiKey}`);
    console.log(`📧 Email: ${scannerUser.email}`);

    await mongoose.disconnect();
  } catch (error) {
    console.error("❌ Error:", error.message);
    process.exit(1);
  }
}

createScannerUser();
