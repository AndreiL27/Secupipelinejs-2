const mongoose = require("mongoose");
require("dotenv").config();

const User = require("../src/models/User");
const Project = require("../src/models/Project");
const Report = require("../src/models/Report");
const Finding = require("../src/models/Finding");

const MONGO_URI = process.env.MONGO_URI;

// Sample data
const sampleProjects = [
  {
    name: "secu-pipeline-js-demo",
    description: "Demo project pentru SecuPipelineJS - DevSecOps Dashboard",
  },
  {
    name: "web-app-frontend",
    description: "Frontend React application with security scanning",
  },
  {
    name: "api-backend-node",
    description: "Node.js REST API with automated security checks",
  },
];

const sampleFindings = [
  {
    findingId: "NPM-001",
    type: "dependency-vuln",
    severity: "high",
    title: "Prototype Pollution in lodash",
    description: "Prototype pollution vulnerability in lodash < 4.17.21",
    file: "package.json",
    cve: "CVE-2020-8203",
  },
  {
    findingId: "NPM-002",
    type: "dependency-vuln",
    severity: "critical",
    title: "Command Injection in shelljs",
    description: "Command injection vulnerability in shelljs < 0.8.5",
    file: "package.json",
    cve: "CVE-2022-0144",
  },
  {
    findingId: "TRIVY-001",
    type: "container",
    severity: "medium",
    title: "Outdated base image",
    description: "Using outdated node:14 base image with known vulnerabilities",
    file: "Dockerfile",
    cve: null,
  },
  {
    findingId: "ZAP-001",
    type: "dast",
    severity: "high",
    title: "Missing X-Frame-Options Header",
    description: "Application is vulnerable to clickjacking attacks",
    file: "/api/login",
    cve: "CWE-1021",
  },
  {
    findingId: "ZAP-002",
    type: "dast",
    severity: "medium",
    title: "Cookie Without Secure Flag",
    description: "Session cookie transmitted over insecure connection",
    file: "/api/auth",
    cve: "CWE-614",
  },
];

async function seed() {
  try {
    console.log("🌱 Starting database seed...");
    console.log(`   Connecting to: ${MONGO_URI}`);

    await mongoose.connect(MONGO_URI);
    console.log("✓ Connected to MongoDB\n");

    // Clear existing data
    console.log("🗑️  Clearing existing data...");
    await Finding.deleteMany({});
    await Report.deleteMany({});
    await Project.deleteMany({});
    await User.deleteMany({});
    console.log("✓ Data cleared\n");

    // Create demo user
    console.log("👤 Creating demo user...");
    const demoUser = await User.create({
      name: "Demo User",
      email: "demo@example.com",
      password: "password123",
      role: "user",
    });
    console.log(`✓ User created: ${demoUser.email}\n`);

    // Create projects with userId
    console.log("📦 Creating projects...");
    const projectsWithUserId = sampleProjects.map((p) => ({
      ...p,
      userId: demoUser._id,
    }));
    const projects = await Project.insertMany(projectsWithUserId);
    console.log(`✓ Created ${projects.length} projects\n`);

    // Create reports and findings for each project
    console.log("📊 Creating reports and findings...");
    let totalReports = 0;
    let totalFindings = 0;

    for (const project of projects) {
      // Create 3 reports per project with different dates
      for (let i = 0; i < 3; i++) {
        const scanDate = new Date();
        scanDate.setDate(scanDate.getDate() - i * 7); // Weekly scans

        const scanners = ["npm-audit", "trivy", "zap"];
        const scanner = scanners[i % scanners.length];

        // Random findings count
        const findingsSubset = sampleFindings.slice(
          0,
          Math.floor(Math.random() * 3) + 2
        );

        const report = await Report.create({
          userId: demoUser._id,
          projectId: project._id,
          scanner,
          buildSha: `${Math.random().toString(36).substring(7)}`,
          buildBranch: i === 0 ? "main" : `feature/update-${i}`,
          buildTimestamp: scanDate,
          totalFindings: findingsSubset.length,
          criticalCount: findingsSubset.filter((f) => f.severity === "critical")
            .length,
          highCount: findingsSubset.filter((f) => f.severity === "high").length,
          mediumCount: findingsSubset.filter((f) => f.severity === "medium")
            .length,
          lowCount: findingsSubset.filter((f) => f.severity === "low").length,
        });

        totalReports++;

        // Create findings for this report
        const findings = findingsSubset.map((f, idx) => ({
          reportId: report._id,
          projectId: project._id,
          findingId: `${f.findingId}-${report._id}-${idx}`,
          type: f.type,
          severity: f.severity,
          title: f.title,
          description: f.description,
          explanation: f.explanation || `${f.title} found in dependencies. Update to latest version to patch.`,
          remediation: f.remediation || `Update the affected package to the latest version: npm install ${f.title.toLowerCase().split(" ")[0]}@latest`,
          testingApproach: f.testingApproach || "Run npm audit to verify the vulnerability is resolved.",
          file: f.file,
          line: f.line || null,
          cve: f.cve,
          fingerprint: `${project.name}-${f.findingId}-${idx}-${Date.now()}`,
        }));

        await Finding.insertMany(findings);
        totalFindings += findings.length;
      }

      // Update project stats
      const projectReports = await Report.find({ projectId: project._id });
      const projectFindings = await Finding.find({ projectId: project._id });

      await Project.findByIdAndUpdate(project._id, {
        totalScans: projectReports.length,
        lastScanDate: projectReports[0]?.createdAt,
        criticalCount: projectFindings.filter((f) => f.severity === "critical")
          .length,
        highCount: projectFindings.filter((f) => f.severity === "high").length,
        mediumCount: projectFindings.filter((f) => f.severity === "medium")
          .length,
        lowCount: projectFindings.filter((f) => f.severity === "low").length,
      });
    }

    console.log(`✓ Created ${totalReports} reports`);
    console.log(`✓ Created ${totalFindings} findings\n`);

    // Summary
    console.log("📈 Database Summary:");
    console.log(`   - Users: ${await User.countDocuments()}`);
    console.log(`   - Projects: ${await Project.countDocuments()}`);
    console.log(`   - Reports: ${await Report.countDocuments()}`);
    console.log(`   - Findings: ${await Finding.countDocuments()}`);
    console.log("\n✅ Seed completed successfully!");
    console.log(`   Login with: demo@example.com / password123\n`);

    await mongoose.connection.close();
    process.exit(0);
  } catch (error) {
    console.error("❌ Seed failed:", error);
    await mongoose.connection.close();
    process.exit(1);
  }
}

seed();
