/**
 * Normalize security scan reports from different tools into a unified format
 */

// Normalize npm audit report
function normalizeNpmAudit(data) {
  const findings = [];

  if (data.vulnerabilities) {
    Object.entries(data.vulnerabilities).forEach(([pkg, vuln]) => {
      findings.push({
        id: `npm-${pkg}-${vuln.via[0]?.source || "unknown"}`,
        type: "dependency-vuln",
        severity: vuln.severity,
        title: `${pkg}: ${vuln.via[0]?.title || "Vulnerability found"}`,
        description: vuln.via[0]?.url || "",
        file: "package.json",
        line: null,
        cve: vuln.via[0]?.cve || null,
        fingerprint: `npm-${pkg}-${vuln.via[0]?.source || vuln.severity}`,
      });
    });
  }

  return findings;
}

// Normalize Trivy scan report (container scanning)
function normalizeTrivy(data) {
  const findings = [];

  if (data.Results) {
    data.Results.forEach((result) => {
      if (result.Vulnerabilities) {
        result.Vulnerabilities.forEach((vuln) => {
          findings.push({
            id: vuln.VulnerabilityID,
            type: "container",
            severity: vuln.Severity.toLowerCase(),
            title: `${vuln.PkgName}: ${vuln.Title || vuln.VulnerabilityID}`,
            description: vuln.Description || "",
            file: result.Target || "Dockerfile",
            line: null,
            cve: vuln.VulnerabilityID,
            fingerprint: `trivy-${vuln.VulnerabilityID}-${vuln.PkgName}`,
          });
        });
      }
    });
  }

  return findings;
}

// Normalize OWASP ZAP report (DAST)
function normalizeZap(data) {
  const findings = [];

  if (data.site && data.site[0] && data.site[0].alerts) {
    data.site[0].alerts.forEach((alert) => {
      findings.push({
        id: `zap-${alert.pluginid}`,
        type: "dast",
        severity: mapZapRisk(alert.riskcode),
        title: alert.name,
        description: alert.desc || "",
        file: alert.uri || "",
        line: null,
        cve: alert.cweid ? `CWE-${alert.cweid}` : null,
        fingerprint: `zap-${alert.pluginid}-${alert.uri}`,
      });
    });
  }

  return findings;
}

// Map ZAP risk codes to severity levels
function mapZapRisk(riskCode) {
  const mapping = {
    3: "high",
    2: "medium",
    1: "low",
    0: "info",
  };
  return mapping[riskCode] || "low";
}

// Normalize Snyk report
function normalizeSnyk(data) {
  const findings = [];

  if (data.vulnerabilities) {
    data.vulnerabilities.forEach((vuln) => {
      findings.push({
        id: vuln.id,
        type: "dependency-vuln",
        severity: vuln.severity,
        title: `${vuln.packageName}@${vuln.version}: ${vuln.title}`,
        description: vuln.description || "",
        file: vuln.from ? vuln.from.join(" > ") : "package.json",
        line: null,
        cve: vuln.identifiers?.CVE?.[0] || null,
        fingerprint: `snyk-${vuln.id}`,
      });
    });
  }

  return findings;
}

// Main normalization function - detects format and normalizes
function normalizeReport(rawData) {
  let normalized = {
    project: rawData.project || "unknown-project",
    build: {
      sha: rawData.build?.sha || "local",
      branch: rawData.build?.branch || "main",
      timestamp: rawData.build?.timestamp || new Date().toISOString(),
    },
    scanner: rawData.scanner || "unknown",
    findings: [],
  };

  // Detect and normalize based on scanner type
  if (rawData.findings && Array.isArray(rawData.findings)) {
    // Already in normalized format
    normalized.findings = rawData.findings;
  } else if (rawData.vulnerabilities && rawData.metadata) {
    // npm audit format
    normalized.scanner = "npm-audit";
    normalized.findings = normalizeNpmAudit(rawData);
  } else if (rawData.Results) {
    // Trivy format
    normalized.scanner = "trivy";
    normalized.findings = normalizeTrivy(rawData);
  } else if (rawData.site) {
    // ZAP format
    normalized.scanner = "zap";
    normalized.findings = normalizeZap(rawData);
  } else if (rawData.vulnerabilities && rawData.ok !== undefined) {
    // Snyk format
    normalized.scanner = "snyk";
    normalized.findings = normalizeSnyk(rawData);
  }

  return normalized;
}

module.exports = {
  normalizeReport,
  normalizeNpmAudit,
  normalizeTrivy,
  normalizeZap,
  normalizeSnyk,
};
