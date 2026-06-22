const express = require("express");
const router = express.Router();
const authController = require("../controllers/authController");
const { protect } = require("../middleware/authMiddleware");
const { body, validationResult } = require("express-validator");

// Validare pentru register
const validateRegister = [
  body("name").notEmpty().withMessage("Name is required"),
  body("email").isEmail().withMessage("Please include a valid email"),
  body("password")
    .isLength({ min: 6 })
    .withMessage("Password must be 6 or more characters"),
];

// Validare middleware wrapper
const validate = (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }
  next();
};

// Rute publice
router.post("/register", validateRegister, validate, (req, res, next) => {
  authController.register(req, res).catch(next);
});

router.post("/login", (req, res, next) => {
  authController.login(req, res).catch(next);
});

router.post("/generate-key", protect, (req, res, next) => {
  authController.generateApiKey(req, res).catch(next);
});

// Rute private (necesită token)
router.get("/me", protect, (req, res, next) => {
  authController.getMe(req, res).catch(next);
});

module.exports = router;
