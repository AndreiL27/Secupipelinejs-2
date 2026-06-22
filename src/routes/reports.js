const express = require("express");
const router = express.Router();
const { body, validationResult } = require("express-validator");
const reportController = require("../controllers/reportController");
const { protect } = require("../middleware/authMiddleware");

/**
 * VALIDARE STRICTA (Security & Anti-DoS)
 */
const validateReport = [
  body("project")
    .trim()
    .notEmpty()
    .withMessage("Project name is required")
    .isString()
    .withMessage("Project must be a string")
    .isLength({ max: 100 })
    .withMessage("Project name too long (max 100 chars)"),

  body("scanner")
    .trim()
    .notEmpty()
    .withMessage("Scanner name is required")
    .isString()
    .isLength({ max: 50 })
    .withMessage("Scanner name too long"),

  body("build.sha")
    .trim()
    .notEmpty()
    .withMessage("Build SHA is required")
    .isAlphanumeric()
    .withMessage("Build SHA must be alphanumeric"),

  body("build.branch").optional().trim().isString(),

  body("findings.*.fingerprint").optional().isString(),

  // Limităm la 5000 elemente per request (Anti-DoS)
  body("findings")
    .isArray({ max: 5000 })
    .withMessage("Findings must be an array (max 5000 items per report)"),

  body("findings.*.id")
    .exists()
    .withMessage("Finding ID is required")
    .isString(),

  body("findings.*.type")
    .exists()
    .isString()
    .isIn(["dependency-vuln", "sast", "dast", "container", "secret", "other"])
    .withMessage("Invalid finding type"),

  body("findings.*.severity")
    .exists()
    .isString()
    .toLowerCase()
    .isIn(["critical", "high", "medium", "low", "info"])
    .withMessage("Severity must be: critical, high, medium, low, or info"),

  body("findings.*.title")
    .exists()
    .withMessage("Finding title is required")
    .isString()
    .isLength({ max: 500 })
    .withMessage("Title too long"),

  body("findings.*.description").optional().isString(),
  body("findings.*.cve").optional({ nullable: true }).isString().trim(),
];

// --- RUTE ---

// APLICĂM PROTECȚIA PENTRU TOATE RUTELE DE MAI JOS
router.use(protect);

// POST /api/reports - Create new report (Scoped to User)
router.post("/", validateReport, async (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  try {
    const result = await reportController.createReport(req.body, req.user._id);
    res.status(201).json(result);
  } catch (error) {
    next(error);
  }
});

// GET /api/reports - Get reports (Scoped to User)
router.get("/", async (req, res, next) => {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 20;
    const project = req.query.project;

    const result = await reportController.getReports(
      page,
      limit,
      project,
      req.user._id
    );
    res.json(result);
  } catch (error) {
    next(error);
  }
});

// GET /api/reports/projects - Get projects (Scoped to User)
router.get("/projects", async (req, res, next) => {
  try {
    const projects = await reportController.getProjects(req.user._id);
    res.json(projects);
  } catch (error) {
    next(error);
  }
});

// GET /api/reports/stats - Get stats (Scoped to User)
router.get("/stats", async (req, res, next) => {
  try {
    const stats = await reportController.getStats(req.user._id);
    res.json(stats);
  } catch (error) {
    next(error);
  }
});

// GET /api/reports/:id - Get report metadata (Scoped to User)
router.get("/:id", async (req, res, next) => {
  try {
    const report = await reportController.getReportById(
      req.params.id,
      req.user._id
    );
    if (!report) {
      return res
        .status(404)
        .json({ error: "Report not found or access denied" });
    }
    res.json(report);
  } catch (error) {
    next(error);
  }
});

// GET /api/reports/:id/findings - Get findings (Scoped to User via Report)
router.get("/:id/findings", async (req, res, next) => {
  try {
    const reportId = req.params.id;
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 20;
    const severity = req.query.severity || "all";

    const result = await reportController.getFindingsByReportId(
      reportId,
      req.user._id, // Verificăm ownership-ul raportului
      page,
      limit,
      severity
    );
    res.json(result);
  } catch (error) {
    next(error);
  }
});

// DELETE /api/reports/:id - Delete report (Scoped to User)
router.delete("/:id", async (req, res, next) => {
  try {
    await reportController.deleteReport(req.params.id, req.user._id);
    res.json({ message: "Report deleted successfully" });
  } catch (error) {
    next(error);
  }
});

module.exports = router;
