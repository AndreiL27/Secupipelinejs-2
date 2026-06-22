const mongoose = require("mongoose");

const findingSchema = new mongoose.Schema(
  {
    reportId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Report",
      required: true,
    },
    projectId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Project",
      required: true,
    },
    findingId: {
      type: String,
      required: true,
    },
    type: {
      type: String,
      enum: ["dependency-vuln", "sast", "dast", "container", "secret", "other"],
      required: true,
    },
    severity: {
      type: String,
      enum: ["critical", "high", "medium", "low", "info"],
      required: true,
    },
    title: {
      type: String,
      required: true,
    },
    description: {
      type: String,
      default: "",
    },
    explanation: {
      type: String,
      default: "",
    },
    remediation: {
      type: String,
      default: "",
    },
    testingApproach: {
      type: String,
      default: "",
    },
    file: {
      type: String,
      default: "",
    },
    line: {
      type: Number,
      default: null,
    },
    cve: {
      type: String,
      default: null,
    },
    fingerprint: {
      type: String,
      required: true,
      unique: true,
    },
    status: {
      type: String,
      enum: ["open", "resolved", "ignored"],
      default: "open",
    },
  },
  {
    timestamps: true,
  }
);

findingSchema.index({ reportId: 1 });
findingSchema.index({ projectId: 1 });
findingSchema.index({ severity: 1 });
findingSchema.index({ fingerprint: 1 });

module.exports = mongoose.model("Finding", findingSchema);
