const mongoose = require("mongoose");
const Report = require("../models/Report");
const Project = require("../models/Project");
const Finding = require("../models/Finding");
const { normalizeReport } = require("../utils/normalize");

class ReportController {
  // Helper: Actualizează statisticile proiectului
  async updateProjectStats(projectId) {
    try {
      const reports = await Report.find({ projectId });
      const findings = await Finding.find({ projectId });

      const counts = findings.reduce(
        (acc, f) => {
          if (f.severity in acc) acc[f.severity]++;
          return acc;
        },
        { critical: 0, high: 0, medium: 0, low: 0 }
      );

      const lastScanDate =
        reports.length > 0
          ? reports.sort((a, b) => b.createdAt - a.createdAt)[0].createdAt
          : null;

      await Project.findByIdAndUpdate(
        projectId,
        {
          totalScans: reports.length,
          lastScanDate: lastScanDate,
          criticalCount: counts.critical,
          highCount: counts.high,
          mediumCount: counts.medium,
          lowCount: counts.low,
        },
        { new: true }
      );
    } catch (error) {
      console.error(
        `[Stats] Error updating project ${projectId}:`,
        error.message
      );
    }
  }

  // CREATE Report
  async createReport(rawData, userId) {
    try {
      const normalized = normalizeReport(rawData);

      // 1. Găsește sau Creează Proiectul (Scoped to User)
      let project = await Project.findOne({
        name: normalized.project,
        userId: userId,
      });

      if (!project) {
        project = await Project.create({
          userId: userId,
          name: normalized.project,
          description: `Security scanning for ${normalized.project}`,
        });
      }

      // 2. Creează Raportul
      const reportData = {
        userId: userId,
        projectId: project._id,
        scanner: normalized.scanner,
        buildSha: normalized.build.sha,
        buildBranch: normalized.build.branch || "main",
        buildTimestamp: normalized.build.timestamp || new Date(),
        totalFindings: normalized.findings.length,
        criticalCount: normalized.findings.filter(
          (f) => f.severity === "critical"
        ).length,
        highCount: normalized.findings.filter((f) => f.severity === "high")
          .length,
        mediumCount: normalized.findings.filter((f) => f.severity === "medium")
          .length,
        lowCount: normalized.findings.filter((f) => f.severity === "low")
          .length,
      };

      const report = await Report.create(reportData);

      // 3. Creează Findings
      if (normalized.findings.length > 0) {
        const findingsToCreate = normalized.findings.map((f) => {
          // --- FIX CRITIC: Eliminăm 'id' pentru a nu confuza Mongoose ---
          const { id, ...cleanFinding } = f;
          // -------------------------------------------------------------

          return {
            ...cleanFinding,
            reportId: report._id,
            projectId: project._id,
            // Asigurăm că fingerprint este unic
            fingerprint:
              f.fingerprint ||
              `${f.findingId}-${Date.now()}-${Math.random()
                .toString(36)
                .substr(2, 9)}`,
          };
        });

        // Folosim ordered: false pentru a continua chiar dacă un finding duplicat eșuează
        await Finding.insertMany(findingsToCreate, { ordered: false });
      }

      // 4. Update stats
      await this.updateProjectStats(project._id);

      return { success: true, reportId: report._id };
    } catch (error) {
      console.error("Error creating report:", error);
      throw new Error(`Failed to create report: ${error.message}`);
    }
  }

  // GET Reports (Scoped)
  async getReports(page, limit, projectName, userId) {
    const skip = (page - 1) * limit;
    const query = { userId: userId };

    if (projectName) {
      const project = await Project.findOne({
        name: projectName,
        userId: userId,
      });
      if (project) {
        query.projectId = project._id;
      } else {
        return {
          reports: [],
          totalReports: 0,
          totalPages: 0,
          currentPage: page,
        };
      }
    }

    const totalReports = await Report.countDocuments(query);
    const reports = await Report.find(query)
      .populate("projectId", "name")
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit);

    return {
      reports,
      currentPage: page,
      totalPages: Math.ceil(totalReports / limit),
      totalReports,
    };
  }

  // GET Findings (Scoped via Report Ownership)
  async getFindingsByReportId(reportId, userId, page, limit, severity) {
    const report = await Report.findOne({ _id: reportId, userId: userId });
    if (!report) {
      throw new Error("Report not found or access denied");
    }

    const skip = (page - 1) * limit;
    const filter = { reportId };

    if (severity && severity !== "all") {
      filter.severity = severity;
    }

    const totalFindings = await Finding.countDocuments(filter);
    const findings = await Finding.find(filter)
      .sort({ severity: 1, createdAt: -1 })
      .skip(skip)
      .limit(limit);

    return {
      findings,
      currentPage: page,
      totalPages: Math.ceil(totalFindings / limit),
      totalFindings,
    };
  }

  // GET Stats (Scoped)
  async getStats(userId) {
    const totalProjects = await Project.countDocuments({ userId });
    const totalReports = await Report.countDocuments({ userId });

    const stats = await Report.aggregate([
      { $match: { userId: new mongoose.Types.ObjectId(userId) } },
      {
        $group: {
          _id: null,
          totalFindings: { $sum: "$totalFindings" },
          critical: { $sum: "$criticalCount" },
          high: { $sum: "$highCount" },
          medium: { $sum: "$mediumCount" },
          low: { $sum: "$lowCount" },
        },
      },
    ]);

    const data = stats[0] || {
      totalFindings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };

    return {
      totalProjects,
      totalReports,
      totalFindings: data.totalFindings,
      severityBreakdown: {
        critical: data.critical,
        high: data.high,
        medium: data.medium,
        low: data.low,
      },
      recentReports: await Report.find({ userId })
        .populate("projectId", "name")
        .sort({ createdAt: -1 })
        .limit(5),
    };
  }

  // GET Projects (Scoped)
  async getProjects(userId) {
    return Project.find({ userId }).sort({ lastScanDate: -1 });
  }

  // GET Report by ID (Scoped)
  async getReportById(id, userId) {
    const report = await Report.findOne({ _id: id, userId: userId }).populate(
      "projectId",
      "name"
    );
    return report;
  }

  // DELETE Report (Simplified)
  async deleteReport(id, userId) {
    try {
      const report = await Report.findOne({ _id: id, userId: userId });

      if (!report) {
        throw new Error("Report not found or access denied");
      }

      await Finding.deleteMany({ reportId: id });
      await Report.findByIdAndDelete(id);

      await this.updateProjectStats(report.projectId);

      return { success: true };
    } catch (error) {
      throw error;
    }
  }
}

module.exports = new ReportController();
