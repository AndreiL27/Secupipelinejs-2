const User = require("../models/User");
const jwt = require("jsonwebtoken");
const crypto = require("crypto"); // <--- ACEASTA LINIE LIPSEA

// Helper pentru generarea token-ului
const generateToken = (id) => {
  return jwt.sign({ id }, process.env.JWT_SECRET, {
    expiresIn: "30d",
  });
};

class AuthController {
  // @desc    Register new user
  // @route   POST /api/auth/register
  async register(req, res) {
    const { name, email, password } = req.body;

    const userExists = await User.findOne({ email });

    if (userExists) {
      res.status(400);
      throw new Error("User already exists");
    }

    const user = await User.create({
      name,
      email,
      password,
    });

    if (user) {
      res.status(201).json({
        _id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        token: generateToken(user._id),
      });
    } else {
      res.status(400);
      throw new Error("Invalid user data");
    }
  }

  // @desc    Authenticate user & get token
  // @route   POST /api/auth/login
  async login(req, res) {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    if (user && (await user.matchPassword(password))) {
      res.json({
        _id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        token: generateToken(user._id),
      });
    } else {
      res.status(401);
      throw new Error("Invalid email or password");
    }
  }

  // @desc    Get current user profile
  // @route   GET /api/auth/me
  async getMe(req, res) {
    const user = await User.findById(req.user._id);
    if (user) {
      res.json({
        _id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        apiKey: user.apiKey,
      });
    } else {
      res.status(404);
      throw new Error("User not found");
    }
  }

  // @desc    Generate/Regenerate API Key
  // @route   POST /api/auth/generate-key
  async generateApiKey(req, res) {
    // Acum 'crypto' este definit și va funcționa
    const apiKey = "secu_" + crypto.randomBytes(32).toString("hex");

    const user = await User.findById(req.user._id);

    if (user) {
      user.apiKey = apiKey;
      await user.save();

      res.json({ apiKey });
    } else {
      res.status(404);
      throw new Error("User not found");
    }
  }
}

module.exports = new AuthController();
