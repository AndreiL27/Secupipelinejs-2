#!/usr/bin/env node

/**
 * Local Pipeline Simulator
 * Simulates CI/CD pipeline locally with real npm audit and mock scans
 * NOW WITH AUTHENTICATION
 */

const { exec } = require("child_process");
const util = require("util");
const axios = require("axios");

const execPromise = util.promisify(exec);

const CONFIG = {
  backendUrl: process.env.BACKEND_URL,
  projectName: "proiectul-lui-Andrei",
  branch: "main",
  sha: Math.random().toString(36).substring(7),
  // Credențiale pentru Pipeline Bot
  userEmail: "andrei@gmail.com",
  userPassword: "ParolaStrong123!",
};

// Color output
const colors = {
  reset: "\x1b[0m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  cyan: "\x1b[36m",
  dim: "\x1b[2m",
};

function log(message, color = "reset") {
  console.log(`${colors[color]}${message}${colors.reset}`);
}

function logStep(step, message) {
  log(`\n[${step}] ${message}`, "cyan");
}

function logSuccess(message) {
  log(`✓ ${message}`, "green");
}

function logWarning(message) {
  log(`⚠ ${message}`, "yellow");
}

function logError(message) {
  log(`✗ ${message}`, "red");
}

// Step 0: Authentication
async function authenticate() {
  logStep("0/4", "Authenticating Pipeline...");

  try {
    // 1. Try to login
    try {
      const res = await axios.post(`${CONFIG.backendUrl}/api/auth/login`, {
        email: CONFIG.userEmail,
        password: CONFIG.userPassword,
      });
      logSuccess("Login successful!");
      return res.data.token;
    } catch (err) {
      // 2. If user doesn't exist (401/404), register
      if (
        err.response &&
        (err.response.status === 401 || err.response.status === 404)
      ) {
        logWarning("Pipeline user not found. Registering...");
        const res = await axios.post(`${CONFIG.backendUrl}/api/auth/register`, {
          name: "Pipeline Bot",
          email: CONFIG.userEmail,
          password: CONFIG.userPassword,
        });
        logSuccess("Registration successful!");
        return res.data.token;
      }
      throw err;
    }
  } catch (error) {
    throw new Error(
      `Authentication failed: ${error.response?.data?.message || error.message}`
    );
  }
}

// Step 1: npm audit
async function runNpmAudit() {
  logStep("1/4", "Running npm audit...");

  try {
    // Adjust path if needed (assuming script is run from root)
    const { stdout } = await execPromise("npm audit --json", {
      maxBuffer: 10 * 1024 * 1024,
    }).catch((e) => e); // Catch audit failures (vulnerabilities found)

    const output = stdout || (await execPromise("npm audit --json")).stdout;
    const auditResult = JSON.parse(output);
    const findings = [];

    if (auditResult.vulnerabilities) {
      Object.entries(auditResult.vulnerabilities).forEach(([pkg, vuln]) => {
        findings.push({
          id: `npm-${pkg}`,
          type: "dependency-vuln",
          severity: vuln.severity,
          title: `${pkg}: Vulnerability found`,
          description:
            vuln.via && vuln.via[0] ? vuln.via[0].url || "No details" : "",
          file: "package.json",
          cve: null,
          fingerprint: `npm-${pkg}-${new Date().getTime()}`,
        });
      });
    }

    return {
      project: CONFIG.projectName,
      build: {
        sha: CONFIG.sha,
        branch: CONFIG.branch,
        timestamp: new Date().toISOString(),
      },
      scanner: "npm-audit",
      findings,
    };
  } catch (error) {
    logWarning("npm audit parsing failed or empty. Using empty report.");
    return {
      project: CONFIG.projectName,
      build: { sha: CONFIG.sha, branch: CONFIG.branch },
      scanner: "npm-audit",
      findings: [],
    };
  }
}

// Step 2: Trivy scan (mock)
function runTrivyScan() {
  logStep("2/4", "Running Trivy container scan (mock)...");

  const findings = [
    {
      id: "CVE-2023-45857",
      type: "container",
      severity: "high",
      title: "axios: Inefficient Regular Expression Complexity",
      description: "Axios contains a vulnerability in regex parsing",
      file: "Dockerfile",
      cve: "CVE-2023-45857",
      fingerprint: `trivy-axios-${Math.random()}`,
    },
    {
      id: "CVE-2024-28849",
      type: "container",
      severity: "medium",
      title: "Node.js base image vulnerability",
      description: "Outdated Node.js version with known issues",
      file: "Dockerfile",
      cve: "CVE-2024-28849",
      fingerprint: `trivy-node-${Math.random()}`,
    },
  ];

  const report = {
    project: CONFIG.projectName,
    build: {
      sha: CONFIG.sha,
      branch: CONFIG.branch,
      timestamp: new Date().toISOString(),
    },
    scanner: "trivy",
    findings,
  };

  logSuccess(`Trivy scan completed (mock): ${findings.length} vulnerabilities`);
  return report;
}

// Step 3: OWASP ZAP scan (mock)
function runZapScan() {
  logStep("3/4", "Running OWASP ZAP DAST scan (mock)...");

  const findings = [
    {
      id: "ZAP-10021",
      type: "dast",
      severity: "high",
      title: "X-Frame-Options Header Not Set",
      description: "Application vulnerable to clickjacking attacks",
      file: "/api/reports",
      cve: "CWE-1021",
      fingerprint: `zap-10021-${Math.random()}`,
    },
  ];

  const report = {
    project: CONFIG.projectName,
    build: {
      sha: CONFIG.sha,
      branch: CONFIG.branch,
      timestamp: new Date().toISOString(),
    },
    scanner: "zap",
    findings,
  };

  logSuccess(`ZAP scan completed (mock): ${findings.length} findings`);
  return report;
}

// Step 4: Send reports to backend
async function sendReports(reports, token) {
  logStep("4/4", "Sending reports to backend...");

  let successCount = 0;
  let failCount = 0;

  for (const report of reports) {
    try {
      const response = await axios.post(
        `${CONFIG.backendUrl}/api/reports`,
        report,
        {
          timeout: 5000,
          headers: {
            Authorization: `Bearer ${token}`, // <--- IMPORTANT: Token Auth
          },
        }
      );

      logSuccess(
        `${report.scanner}: Report sent (ID: ${response.data.reportId})`
      );
      successCount++;
    } catch (error) {
      logError(
        `${report.scanner}: Failed to send report - ${
          error.response?.data?.message || error.message
        }`
      );
      // if (error.response?.data?.errors) console.log(error.response.data.errors);
      failCount++;
    }
  }

  return { successCount, failCount };
}

// Main pipeline
async function runPipeline() {
  log("\n===========================================", "cyan");
  log("  SecuPipelineJS - Local Pipeline Runner", "cyan");
  log("===========================================\n", "cyan");

  try {
    // 0. Authenticate
    const token = await authenticate();

    // 1-3. Run all scans
    const npmReport = await runNpmAudit();
    const trivyReport = runTrivyScan();
    const zapReport = runZapScan();

    const reports = [npmReport, trivyReport, zapReport];

    // 4. Send to backend
    const { successCount, failCount } = await sendReports(reports, token);

    // Summary
    log("\n===========================================", "cyan");
    log("  Pipeline Summary", "cyan");
    log("===========================================\n", "cyan");

    log(`Total scans: ${reports.length}`);
    log(`Reports sent: ${successCount}`, successCount > 0 ? "green" : "red");
    log(`Reports failed: ${failCount}`, failCount > 0 ? "red" : "green");

    if (failCount === 0) {
      log("\n✓ Pipeline completed successfully!", "green");
      log(`View dashboard: http://localhost:3000`, "cyan");
    }
  } catch (error) {
    logError(`\nPipeline failed: ${error.message}`);
    process.exit(1);
  }
}

// Run pipeline
if (require.main === module) {
  runPipeline();
}

module.exports = { runPipeline };
