#!/usr/bin/env node

/**
 * SecuPipelineJS - Remote Agent (CommonJS / Universal Version)
 */

const { exec } = require("child_process");
const util = require("util");
const https = require("https");
const http = require("http");
const fs = require("fs");
const path = require("path");

const execPromise = util.promisify(exec);

// Configurare
const CONFIG = {
  serverUrl: process.env.SECU_SERVER || "https://secupipelinejs-suui.onrender.com",
  apiKey: process.env.SECU_API_KEY,
  projectDir: process.cwd(),
};

// Culori
const colors = {
  reset: "\x1b[0m",
  green: "\x1b[32m",
  red: "\x1b[31m",
  cyan: "\x1b[36m",
  yellow: "\x1b[33m",
  dim: "\x1b[2m",
};

const log = (msg, color = "reset") =>
  console.log(`${colors[color] || colors.reset}${msg}${colors.reset}`);

if (!CONFIG.apiKey) {
  log("Error: SECU_API_KEY is required.", "red");
  process.exit(1);
}

// 1. Extragere informații Git
async function getGitInfo() {
  try {
    const [sha, branch, author] = await Promise.all([
      execPromise("git rev-parse --short HEAD").then((r) => r.stdout.trim()),
      execPromise("git rev-parse --abbrev-ref HEAD").then((r) =>
        r.stdout.trim()
      ),
      execPromise("git log -1 --pretty=format:'%an'").then((r) =>
        r.stdout.trim()
      ),
    ]);
    return { sha, branch, author };
  } catch (e) {
    return { sha: "localbuild", branch: "unknown", author: "unknown" };
  }
}

// 2. HTTP Request Robust
function postData(endpoint, data) {
  return new Promise((resolve, reject) => {
    let url;
    try {
      url = new URL(CONFIG.serverUrl + endpoint);
    } catch (e) {
      return reject(new Error("Invalid Server URL"));
    }

    const lib = url.protocol === "https:" ? https : http;
    const body = JSON.stringify(data);

    const req = lib.request(
      url,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": CONFIG.apiKey,
        },
      },
      (res) => {
        let responseBody = "";
        res.on("data", (chunk) => (responseBody += chunk));
        res.on("end", () => {
          try {
            if (res.statusCode >= 200 && res.statusCode < 300) {
              resolve(JSON.parse(responseBody));
            } else {
              let errMsg = responseBody;
              try {
                const jsonErr = JSON.parse(responseBody);
                if (jsonErr.errors && Array.isArray(jsonErr.errors)) {
                  errMsg = `${jsonErr.errors[0].msg} (Field: ${jsonErr.errors[0].path})`;
                } else if (jsonErr.message) {
                  errMsg = jsonErr.message;
                }
              } catch (e) {}
              reject(new Error(`Server ${res.statusCode}: ${errMsg}`));
            }
          } catch (e) {
            reject(new Error("Invalid JSON response from server"));
          }
        });
      }
    );
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

// 3. Parsare npm audit + Enrichment
function parseAudit(jsonString) {
  try {
    const data = JSON.parse(jsonString);
    const vulns = data.vulnerabilities || {};
    
    let vulnerabilityKnowledge = {};
    try {
        vulnerabilityKnowledge = require("./backend/src/data/vulnerabilityKnowledge");
    } catch (importErr) {
        // Ignorăm în tăcere dacă KB-ul local lipsește în producție
    }

    return Object.entries(vulns).map(([pkg, vuln]) => {
      let severity = vuln.severity || "low";
      if (severity === "moderate") severity = "medium";

      const via = vuln.via && vuln.via[0];
      const rawUrl = typeof via === "object" ? via.url : "";
      const title = typeof via === "object" ? via.title : `Vulnerability in ${pkg}`;

      // --- AICI ESTE VALOAREA AUTOMATĂ DE FALLBACK ---
      // Dacă url-ul extras nu este valid sau lipsește, creăm link-ul de căutare generală
      const sourceUrl = (typeof rawUrl === "string" && rawUrl.startsWith("http"))
        ? rawUrl
        : `https://github.com/advisories?query=${pkg}`;

      const uniqueId = `npm-${pkg}`;

      // Preluare informații din knowledge base
      const pkgKnowledge = vulnerabilityKnowledge[pkg] || {};
      const vulnDetails = pkgKnowledge.commonVulnerabilities?.[Object.keys(pkgKnowledge.commonVulnerabilities || {})[0]] || {};

      return {
        id: uniqueId,
        findingId: uniqueId,
        type: "dependency-vuln",
        severity: severity,
        title: title || vulnDetails.title || `Vulnerability in ${pkg}`,
        description: sourceUrl, // Folosește URL-ul valid garantat
        explanation: vulnDetails.explanation || `Security issue detected in ${pkg} dependency.`,
        remediation: vulnDetails.remediation || `Update ${pkg} to the latest version: npm install ${pkg}@latest`,
        testingApproach: vulnDetails.testingApproach || `After updating, run: npm audit and npm test to verify the fix.`,
        file: "package.json",
        fingerprint: `npm-${pkg}-${severity}-${new Date().getTime()}`,
      };
    });
  } catch (e) {
    console.error(colors.red + "[!] Eroare internă la parsarea JSON-ului de audit: " + e.message + colors.reset);
    return [];
  }
}

// Main
async function runScan() {
  log("\n🚀 Starting Agent...", "cyan");

  const pkgPath = path.join(CONFIG.projectDir, "package.json");
  if (!fs.existsSync(pkgPath)) {
    log("Error: No package.json found.", "red");
    process.exit(1);
  }

  const pkg = require(pkgPath);
  const gitData = await getGitInfo();

  log(`Target: ${pkg.name} (${gitData.branch})`, "dim");
  log("Running npm audit...", "yellow");

  let findings = [];
  try {
    const isWin = process.platform === "win32";
    const { stdout } = await execPromise(
      `${isWin ? "npm.cmd" : "npm"} audit --json`,
      { maxBuffer: 10 * 1024 * 1024 }
    );
    findings = parseAudit(stdout);
  } catch (err) {
    if (err.stdout) {
      findings = parseAudit(err.stdout);
    } else {
      log(`Audit failed: ${err.message}`, "red");
    }
  }

  log(
    `Found ${findings.length} issues. Sending report...`,
    findings.length > 0 ? "red" : "green"
  );

  const report = {
    project: pkg.name || "unknown",
    scanner: "agent-cli",
    build: {
      sha: gitData.sha,
      branch: gitData.branch,
      timestamp: new Date().toISOString(),
    },
    findings: findings,
  };

  try {
    const res = await postData("/api/reports", report);
    log(`✓ Report Sent! ID: ${res.reportId}`, "green");
    log(`🔗 Dashboard: ${CONFIG.serverUrl}/report/${res.reportId}\n`, "cyan");
  } catch (err) {
    log(`✗ Error: ${err.message}`, "red");
    process.exit(1);
  }
}

runScan();