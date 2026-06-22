const mongoose = require("mongoose");

const reportSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    projectId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Project",
      required: true,
    },
    scanner: {
      type: String,
      required: true,
      enum: [
        "npm-audit",
        "snyk",
        "trivy",
        "zap",
        "sonarqube",
        "eslint",
        "agent-cli",
        "other",
      ],
    },
    buildSha: {
      type: String,
      required: true,
    },
    buildBranch: {
      type: String,
      default: "main",
    },
    buildTimestamp: {
      type: Date,
      default: Date.now,
    },
    totalFindings: {
      type: Number,
      default: 0,
    },
    criticalCount: {
      type: Number,
      default: 0,
    },
    highCount: {
      type: Number,
      default: 0,
    },
    mediumCount: {
      type: Number,
      default: 0,
    },
    lowCount: {
      type: Number,
      default: 0,
    },
    status: {
      type: String,
      enum: ["pending", "completed", "failed"],
      default: "completed",
    },
  },
  {
    timestamps: true,
  }
);

reportSchema.index({ userId: 1, createdAt: -1 }); // Pentru Dashboard rapid
reportSchema.index({ projectId: 1, createdAt: -1 });

module.exports = mongoose.model("Report", reportSchema);
